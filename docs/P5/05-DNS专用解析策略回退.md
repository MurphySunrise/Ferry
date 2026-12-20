# P5-05 DNS 专用解析策略失效后的错误回退

状态：已修复，有回归测试。验证级别 `[模拟测试]`（回环上的多个模拟 DNS 服务器，各自记录收到的域名；规则集由回环上的 HTTP 服务器提供；内核跑在临时目录里。没有向任何真实解析器发过查询）。DoT / DoH 上游没有测（见"没有做的"）。

## 审查结论与代码是否相符

相符，而且原来是有意这么写的。修复前：

- `ferry-dns/src/policy.rs` 的 `PolicyTable::lookup` 用 `key.contains(sets, domain) == Some(true)` 判断，钩子回答 `None`（没有这个集合、没有载入、没有钩子）和回答 `Some(false)`（不在集合里）走的是同一条路：跳过这个条目，继续往后，最后落到 `nameserver`。
- `ferry-core/src/dns.rs` 的提示原文就是 "until it is, names in it are treated as not in it"（载入前其中的域名按"不在集合里"处理）。
- `ferry-dns/src/tests_ext.rs` 里有一条断言把这个行为固定了下来（没有钩子时 `geosite:cn` 的域名 `bar.cn` 发到了 `nameserver`）。

同一个写法还出现在另外两处，一并核实：

| 位置 | 修复前 | 结论 |
|---|---|---|
| `proxy-server-nameserver-policy` | 同一张表、同一个 `lookup` | 同样外泄，一并修 |
| `fallback-filter.geosite` | 分类问不了就当"不在"，于是主服务器和 fallback 同时被问 | 外泄给主服务器，一并修 |
| `fake-ip-filter` 里的 `geosite:` / `rule-set:`（白名单模式） | 集合问不了就当"没列出"，域名拿真实结果，查询发出去 | 不是发错服务器，但本可以一个查询都不发；一并改 |
| `fallback-filter.geoip` 没有 GeoIP 数据库 | 非私有地址一律以 fallback 的结果为准 | **与"会外泄"不符**：这个过滤器的设计就是主服务器和 fallback 都问，数据库只决定用谁的结果，没有数据库时用 fallback 的。没有改，补了一条测试固定现状 |
| `respect-rules` | DNS 流量走 `Dispatcher::route_own`，和普通连接是同一个规则引擎（三值匹配、规则集未载入时不放行到 DIRECT） | **DNS 这一侧没有自己的回退**；补了一条测试。组内含 DIRECT 成员的那个漏洞属于第 01 项（rules.rs），修好后这里自动受益 |
| 配置重载、网络变化后的缓存 | 重载换整个引擎，缓存从空开始；网络变化清空 | **没有问题**。真正的漏洞是规则集"原地"载入或更新时缓存不清，见下 |

缓存的键只有"问题"（域名、类型），不带"问的是哪组服务器"。主解析器和代理服务器解析器各有一份缓存，但同一个解析器里所有策略条目、`nameserver`、`fallback` 共用一份。规则集下载完成后是原地填进去的（`fetch_assets`、`retry_sets`，不重载配置），所以域名换了归属之后，旧服务器给的答案还会一直用到 TTL 结束（上限 `max_ttl` 3600 秒）。

## 复现和修复前的结果

测试写在 `crates/ferry-dns/src/tests_ext/policy_unknown.rs`，先在提交 2924d0d 的代码上跑（2026-12-19）。

配置：`nameserver: [普通]`，`nameserver-policy: {'rule-set:Corp': [专用]}`，规则集 `Corp` 还没有载入。

`a_name_that_may_belong_to_an_unloaded_set_is_not_sent_to_the_ordinary_servers`，修复前的输出：

```
rule-set:Corp: the ordinary server was asked ["db.corp.test", "db.corp.real.test"] (dedicated: []);
resolve gave Ok([10.0.0.1]), the application got rcode 0
```

两个域名都发给了普通服务器，专用服务器一个也没收到，`resolve` 返回的是普通服务器的地址，应用拿到的是 NOERROR。

`an_updated_set_drops_the_answers_cached_under_the_old_content`（规则集已载入，更新后多了一个域名 `moved.test`），修复前的输出：

```
the ordinary server's cached answer was served for a name that now belongs to the dedicated one
  left: [10.0.0.1]
 right: [10.0.0.2]
```

`fallback-filter.geosite` 和经过内核粘合层的那几条测试是修复后才写的，没有在旧代码上跑过；旧行为现在等于 `on-policy-unavailable: skip`，这些测试的 `skip` 分支断言的就是它（普通/主服务器收到了域名）。

## 原因

1. 钩子 `DomainSets` 本来就有三种回答（`Some(true)` / `Some(false)` / `None`），但所有用它的地方都把 `None` 并进了 `Some(false)`。
2. 内核这边 `Sets::rule_set` 对"订阅里没有这个规则集""还没载入""是 IP 网段类型"都回答 `None`，也没有办法告诉 DNS 层"内容变了"。
3. 缓存不知道答案来自哪组服务器，集合内容原地变化时没有人清它。

## 修改

### 三种结果

`PolicyTable::lookup` 现在返回 `Verdict`：

- `Entry(n)`：第 n 个条目明确匹配；
- `NoEntry`：明确没有条目匹配；
- `Unknown { first, entries, otherwise }`：在决定归属的那一步之前有问不了的集合。`entries` 是这些集合所在的条目，`otherwise` 是"假如这些集合都不含这个域名"时的归属。

规则没有变的部分：条目按书写顺序试，写在问不了的集合**前面**的域名键照常生效，不受影响。同一个条目里的两个元素（`geosite:missing,cn`）有一个问不了、另一个匹配，归属是确定的。

`ResolverSet::route` 把 `Unknown` 变成去向：

1. 所有可能的去向（`entries` 里每个条目的服务器，加上 `otherwise` 的服务器）是同一组服务器时，没有什么要决定的，照常解析并缓存。例如 `geosite:cn` 指向的服务器就是 `nameserver` 本身。配了 `fallback` 时"没有条目"的去向不止 `nameserver`，不算相同。
2. 否则按 `on-policy-unavailable` 处理。

### 新的设置项 `dns.on-policy-unavailable`（Ferry 自己的键）

| 值 | 含义 |
|---|---|
| `reject`（默认） | 可能属于这个集合的域名不解析：`resolve` 返回错误，应用收到 SERVFAIL，不发给任何服务器。错误信息写明是哪个域名、哪个集合 |
| `policy` | 当作属于：发给该条目的服务器（有多个问不了的集合时取书写顺序里的第一个） |
| `skip` | 当作不属于：跳过该条目，交给后面的条目或 `nameserver` / `fallback`。这是修复前的行为，也是 mihomo 的行为，会把集合里的域名发给本想避开的服务器 |

不认识的值按 `reject` 处理并提示（`on-policy-unavailable-unknown`），不会让整份配置被拒绝。这个键在 `RawDnsConfig` 里有了字段，所以兼容性检查不再把它报成 `unknown-key`（DNS 部分的未知键就是从这个结构的剩余字段来的，`compat.rs` 没有另一张表）。取名参照了代理组的 `on-failure: reject | direct`。

同一个设置也管另外两处（只有 `skip` 保留旧行为）：

- `fallback-filter.geosite` 问不了：只问 fallback。fallback 在两种情况下都会被问，主服务器只在"不在分类里"时才该被问，所以这样做不需要让查询失败。
- `fake-ip-filter` 的集合问不了（白名单模式）：给假地址，一个查询都不发。黑名单模式本来就是给假地址，没有变。

凡是按"假定"选的服务器（`policy`、`skip`，以及 fallback 那一处），拿到的答案不进缓存。

### 缓存与规则集的动态更新

- `DomainSets` 多了一个带默认实现的方法 `revision()`：集合内容变了就换一个数。
- `RuleSet` 多了一个计数器，每次 `store`（首次载入、重试成功、定期刷新）加一，在新内容可见之后才加（`rules.rs` 里 4 处小改动，是第 01/03 项的文件，只加不改）。
- 内核的 `Sets` 只盯 DNS 部分点名的规则集，`revision()` 是它们计数器的和。GEOSITE 数据到了是整份配置重载，本来就从空缓存开始。
- `Dns::lookup` 每次查缓存前比较一次这个数；变了就清空两个解析器的缓存和在途表，然后按新内容重新判断。在途的查询照常回答已经在等的人，但答案不进缓存（`fetch` 在定路由之前记下这个数，写缓存时在缓存锁里再核一次）。
- 整份缓存一起清，不按域名挑：一次更新挪动了哪些域名，在这一层看不出来。

假地址的映射不受任何一项影响：映射按域名存在地址池里，不经过缓存；集合载入后某个域名从"给假地址"变成"给真实结果"，之前发出去的假地址仍然指回这个域名（有测试）。

### 内核一侧

- `dns::Sets`：订阅里没有的规则集、没载入的规则集、数据里没有的 GEOSITE 分类、整份 GEOSITE 数据缺失，都回答 `None`；已载入的 IP 网段类型规则集回答 `Some(false)`（确定不含任何域名）。
- 提示文字改了：`domain-set-pending`、`geosite-pending`、`domain-set-missing` 不再说"按不在集合里处理"，而是写出当前 `on-policy-unavailable` 的后果。规则集载入之后，"还没有载入"这条提示自动消失（以前要到下一次重载）。
- 没有改 `compat.rs`：提示的级别没有动（pending 是 info，missing 是 warning）。

### 能看到什么

- `GET /ferry/dns` 新增：`config.onPolicyUnavailable`；`policy.onUnavailable`、`policy.unavailableSets`（现在问不了的集合，每次现查）、`policy.withheld`（因此没有发出的查询数）、`policy.lastWithheld`（最近一次的原因）。原有字段没有变。
- 功能状态里的 DNS：有问不了的集合时是 `degraded`，原因写明集合名、处理方式和没发出的次数。
- 日志：每个集合在每份配置里警告一次（`DNS query withheld: …`），之后只计数；每次拒绝有 debug 日志。

界面没有改，新增的 `policy` 字段目前只能从接口和功能状态的原因里看到。

## 验证

2026-12-19，工作区里同时有第 01–04、06 项正在进行的修改：

- `cargo test -p ferry-dns`：93 通过，0 失败，1 忽略（原有的 `real_resolvers`，要访问真实解析器）。修复前是 77 通过、1 忽略。
- `cargo test --workspace --no-fail-fast`：全部通过。ferry-common 27，ferry-core 272（10 忽略），ferry-dns 93（1 忽略），ferry-gui 7，ferry-proxy 105（17 忽略），ferry-tun 109（3 忽略），0 失败。
- `policy_unknown` 的 15 条测试连跑 20 遍都通过。

中途有一次全量运行里 `providers::tests::a_rebuild_keeps_choices_test_results_and_saved_selections` 失败（保存的节点选择，第 03 项正在改的地方，和 DNS 无关），之后的两次全量运行都通过。

### 新增测试

`crates/ferry-dns/src/tests_ext/policy_unknown.rs`（15 条，全部用会记录收到域名的回环 DNS 服务器）：

| 测试 | 看什么 |
|---|---|
| `a_name_that_may_belong_to_an_unloaded_set_is_not_sent_to_the_ordinary_servers` | 审查的场景，`rule-set:` 未载入、`geosite:` 没有数据、规则集不存在三种写法：两个服务器都没收到，`resolve` 报错，应用收到 SERVFAIL，诊断里有集合名和次数；载入后各归各位 |
| `without_the_domain_set_hook_a_set_key_is_unavailable_not_empty` | 没有钩子时同样处理 |
| `on_policy_unavailable_decides_where_a_name_goes_while_a_set_cannot_be_asked` | 三个值各自发到了哪个服务器；按假定取得的答案不进缓存；钩子不报告变化时载入后也不会用到旧答案 |
| `only_names_the_unavailable_set_could_change_are_withheld` | 域名键、`+.后缀`、`geosite:`、`rule-set:` 混写，UDP 和 TCP 上游混用：写在前面的键和去向相同的条目照常解析，其余不发 |
| `an_entry_with_the_servers_of_nameserver_withholds_nothing` | 条目的服务器就是 `nameserver` 时不拒绝；加了 fallback 就不算相同 |
| `an_updated_set_drops_the_answers_cached_under_the_old_content` | 规则集更新后不再用旧服务器的缓存答案 |
| `a_reload_with_another_policy_does_not_serve_the_old_servers_answers` | 重载后的缓存（原来就是对的，固定下来） |
| `proxy_server_names_follow_the_same_rule` | `proxy-server-nameserver-policy` |
| `a_fallback_filter_category_that_cannot_be_asked_keeps_names_from_the_main_servers` | `fallback-filter.geosite`，三个值 |
| `a_missing_geoip_database_lets_the_fallback_servers_decide` | 没有 GeoIP 数据库时的现状 |
| `a_fake_ip_filter_set_that_cannot_be_asked_sends_nothing` | 白名单、黑名单两种模式；假地址映射在集合载入前后一致 |
| `a_local_only_name_behind_an_unavailable_set_is_not_answered_as_if_no_entry_named_it` | `.local` 之类的名字 |
| `concurrent_questions_during_the_transition_never_reach_the_wrong_server` | 16 个任务在"未载入→已载入"期间不停地问，UDP 一轮、TCP 一轮：普通服务器没收到集合里的域名，专用服务器没收到集合外的域名，每次查询 5 秒内结束 |
| `answers_fetched_on_an_assumption_do_not_outlive_the_transition` | `skip` 和 `policy` 下并发查询跨过载入时刻，之后的答案都来自正确的服务器 |
| `on_policy_unavailable_is_read_from_the_dns_section` | 键的读取、默认值、不认识的值、提示文字 |

`crates/ferry-dns/src/policy.rs`：`a_table_without_unavailable_sets_is_never_unknown`；`keys_are_tried_in_order_…` 和 `fallback_filter_decisions` 补了三值的断言。

`crates/ferry-core/src/dns_policy_tests.rs`（4 条，经过真实的内核粘合层）：

| 测试 | 看什么 |
|---|---|
| `a_rule_set_that_has_not_loaded_keeps_its_names_from_the_ordinary_servers` | 规则集由回环 HTTP 服务器提供，先回 500 再回内容；不写键、`reject`、`policy`、`skip` 四轮：载入前各服务器收到了什么，`GET /ferry/dns` 和功能状态怎么显示；规则集原地载入后不重载配置就各归各位，提示消失 |
| `a_set_that_does_not_exist_fails_closed_and_says_so` | 订阅里没有的规则集、数据里没有的 GEOSITE 分类 |
| `the_cores_sets_say_cannot_tell_for_what_is_not_there` | `Sets` 的三种回答和 `revision()` |
| `respect_rules_does_not_send_a_query_directly_past_a_rule_set_that_is_not_loaded` | `respect-rules` 下，未载入的规则集后面是 `MATCH,DIRECT` 时查询被拒绝而不是直连；载入后经节点发出 |

`crates/ferry-core/src/features.rs`：DNS 功能状态的测试补了"有问不了的集合"两种情况。

### 改了断言的旧测试

没有删测试，这一项没有加忽略标记。（ferry-core 的忽略数比提交 2924d0d 多 2，是第 01/03 项新加的两条基准测试 `bench_only_direct`、`bench_lookup_past_pending_rule_sets`，不是这一项的。）有三处旧断言固定的是这次要修的行为，改了并在原处写了说明：

- `tests_ext.rs` `policy_sends_each_name_to_its_entry_only` 末尾：原来断言没有钩子时 `bar.cn` 发到了 `nameserver`。现在断言默认不发，`skip` 下才发（即原行为原样保留在 `skip` 里）。
- `policy.rs` `keys_are_tried_in_order_and_neighbouring_domain_keys_form_one_group`：没有钩子时原来断言"没有条目"和"第 4 条"，现在是 `Unknown`。
- `policy.rs` `fallback_filter_decisions`：没有钩子时原来断言 `only_fallback` 为假，现在是"无法判断"。

### 性能

正常情况（没有问不了的集合）下每次查询多出来的工作：策略里有 `geosite:` / `rule-set:` 键时，一次钩子调用加一次原子量比较；策略里没有这类键时什么都不多。`lookup` 的循环和原来的 `find_map` 做的是同样的比较，只有遇到问不了的集合才分配内存。

实测：一个临时的小程序（放在暂存目录，没有进仓库），release 构建，分别链接提交 2924d0d 的 `ferry-dns` 和现在的，回环 UDP 上游，256 个已缓存的域名循环 `resolve`，以及每轮 2000 个没问过的域名。机器上同时有别的构建在跑（load average 约 8），三次里第二次明显受干扰，下面是第一、三次（7 轮的中位数）：

| | 修复前 | 修复后 |
|---|---|---|
| 缓存命中，策略里没有集合 | 151 / 156 ns | 153 / 156 ns |
| 缓存命中，策略里有 `geosite:` 和 `rule-set:` | 149 / 151 ns | 161 / 153 ns |
| 缓存未命中（含回环往返），没有集合 | 89.6 / 92.9 µs | 93.2 / 109.2 µs |
| 缓存未命中，有集合 | 87.6 / 104.7 µs | 108.6 / 129.6 µs |

缓存命中的差别在几纳秒以内，和两次运行之间的波动同一个量级。缓存未命中的数字由回环往返决定，波动比差别大，这组数据看不出变慢，也不足以证明完全没有变化。

## 没有做的、已知限制

- **DoT / DoH 没有测。** 现有的测试辅助没有本地的 TLS 模拟服务器（需要自签证书），不便宜。去向是在选服务器组的时候决定的，早于传输方式，UDP 和 TCP 的测试覆盖了这个决定；DoT / DoH 的传输本身只有原有的单元测试。
- **默认 `reject` 在数据到不了的时候会一直解析失败。** 规则集在换上配置之前会预先下载，正常情况下不会处于未载入状态；GEOSITE 数据是换上之后在后台下载的。下载走系统解析器直连，不经过 Ferry 的 DNS，所以不开 TUN 时不受影响。开着 TUN、`nameserver-policy` 用了 `geosite:`、数据文件又不存在时，下载本身的连接要么直连（要解析域名），要么走节点（没写 `proxy-server-nameserver` 时节点域名也归这张策略表），都可能被拒绝，于是数据下不来、解析也恢复不了。出路：先关 TUN 让数据下载一次（之后留在磁盘上）；或在集合键前面给下载域名写一条域名键；或写 `on-policy-unavailable: policy` / `skip`。这是"默认拒绝"的代价，要不要换默认值见"需要决定的事"。
- **classical 类型的规则集只看 DOMAIN 和 DOMAIN-SUFFIX。** `RuleSet::contains_domain` 不看 DOMAIN-KEYWORD、DOMAIN-REGEX 这些条目，只被它们匹配的域名在 DNS 策略里得到的是"明确不在"。这是原有的限制，在 `rules.rs` 里，这次没有动。
- **不存在的集合永远是"无法判断"。** 订阅里把规则集或分类的名字写错了，默认情况下相关域名会一直解析失败（提示里写明了是哪个）。
- 载入时刻正在途中的查询：已经在等的人会收到答案（`reject` 下是拒绝），不进缓存；新来的查询按新内容走。
- 规则集每次刷新都会清空整份 DNS 缓存，即使内容没有变化。默认刷新间隔是一天。
- 没有实现 `revision()` 的钩子：集合"从没有到有"仍然安全（按假定取得的答案不缓存），但"内容更新"后旧答案要等 TTL。内核自己的 `Sets` 实现了。
- `policy.withheld` 等计数在重载配置后归零。
- 界面没有显示新增的字段。
- 真实网络下没有验证过（真实的 DoH / DoT 上游、真实规则集的下载时序），列入验收清单。

## 需要决定的事

1. 默认值用 `reject` 是否合适。它最安全，但有上面说的 TUN 首次启动问题；`policy` 不会卡住，代价是集合外的域名在数据到之前也发给了专用服务器。
2. 键名和取值（`on-policy-unavailable: reject | policy | skip`）是否就这样定。
3. classical 规则集里的 DOMAIN-KEYWORD / DOMAIN-REGEX 要不要让 DNS 策略也认。
4. 兼容性检查里这几条提示的级别要不要提高（现在 pending 是 info）。这会影响第 02 项"自动更新出现新的高风险问题时暂存"的判断，所以没有擅自改。
5. 界面的 DNS 卡片要不要显示"现在无法判断的集合"和没发出的查询数。
