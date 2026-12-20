# P5-09 UDP 多域名同端口的回包归属

状态：已修复，有回归测试。验证级别 `[模拟测试]`（协议层用 `loopback_tests.rs` 里的回环服务器；内核层用真实 DIRECT 出站到回环 echo 服务器，以及一个模拟"分不清域名"的出站；没有用 sing-box 等真实服务端复测本项，没有改系统设置）。

## 审查结论与代码是否相符

相符，范围比审查写的大一些：

- `NamesApart`（a72413b）只解决了"每个域名一个关联"（sing-box 只解析关联里第一个包的域名），**没有**解决回包归属：服务端回包的来源写的是它解析出的 IP，`NamesApart` 原样交给调度器，调度器再靠"同一通道里只有一个目的地用这个端口"去猜。所以 Trojan、SOCKS5（以及回包写 IP 的 Shadowsocks 服务端）在两个域名同端口时就猜不出来了。
- VLESS、VMess、AnyTLS（含 UoT 的单目的地流）本来就对：每个目的地一条流，回包按这条流的目的地标记。
- DIRECT 有另一个更直接的问题：几个目的地解析到同一个地址时，反查表只记最后一个，回包被标成最后那个域名，**连发往这个 IP 本身的包的回包也被标成域名**。

## 原因

1. `dispatcher.rs::udp_replies` 先按（通道，回包来源）精确查原始目标；查不到时，如果这个通道里恰好只有一个目的地用这个端口，就认定是它。这在两个域名同端口时失效（回包来源变成真实 IP，统计记到"未归属"），在其中一个目的地的记录刚结束时更会**认错**：晚到的回包被交给另一个域名，算进它的下载量。
2. `udp.rs::NamesApart` 的单域名关联把服务端给的来源（IP）原样上报。
3. `direct.rs` 的 `Names.reverse` 是"地址 → 最后一个解析到它的名字"。

## 复现和修复前的结果

修复前（相关文件为提交 131f845 的内容）：

协议层，`loopback_tests.rs::udp_replies_come_from_the_destination_they_answer_on_every_protocol`：同一个套接字向 `a.test:P`、`b.test:P`（测试服务器把 `.test` 都解析成 127.0.0.1）和 `127.0.0.1:P` 各发一个包，看每个回包报告的来源：

| 协议 | a.test 的回包 | b.test 的回包 | 127.0.0.1 的回包 |
|---|---|---|---|
| DIRECT | **b.test** | b.test | **b.test** |
| Trojan | **127.0.0.1** | **127.0.0.1** | 127.0.0.1 |
| SOCKS5 | **127.0.0.1** | **127.0.0.1** | 127.0.0.1 |
| Shadowsocks | a.test | b.test | 127.0.0.1 |
| VLESS / VMess / AnyTLS | a.test | b.test | 127.0.0.1 |

（Shadowsocks 对，是因为测试用的 shadowsocks-rust 服务端回包时照抄请求里的地址；回包写解析后 IP 的服务端会和 Trojan 一样。）

内核层：

- `dispatcher.rs::udp_replies_from_one_address_for_two_names_keep_their_names`（真实 DIRECT，TUN 假 IP 198.18.0.1 = a.test、198.18.0.2 = b.test）：失败于"Tun: the reply to 198.18.0.1:… came from 198.18.0.2:…"——应用发给 a.test 的回包从 b.test 的假 IP 回来。
- `dispatcher.rs::a_udp_reply_is_never_matched_to_a_destination_by_its_port`（模拟出站：域名的回包一律报 10.0.0.1）：a.test 发一个慢回包的请求，它的连接记录随后被关闭，再发 b.test。修复前实际：b.test 的回包来源 198.18.0.2（按端口猜的），**a.test 晚到的回包也报成 198.18.0.2**，b.test 那一行下载 7 字节（自己 1 + a 的 6）。

## 修改

- `ferry-proxy/src/udp.rs`（`NamesApart` 的单域名关联 `NameLink`）：这个关联只往这一个域名发包，所以从某个 IP、且端口等于该域名端口的回包，报告为来自这个域名；其他端口的回包照原样报告。
- `ferry-proxy/src/direct.rs`：反查表改为"每个远端地址在共享套接字上属于第一个发往它的目的地"（`Names::owner`，IP 目标和域名目标同等对待）。之后另一个目的地用到同一个地址（两个域名解析到同一 IP，或域名和这个 IP 本身），就给它单开一个套接字（`Names::apart`），这个套接字上的回包标记为它自己。只在地址冲突时才多开套接字；每个 DIRECT 通道最多 64 个，满了关掉最久没用的。
- `ferry-core/src/dispatcher.rs::udp_replies`：删掉按端口猜的回退。回包只按（通道，报告的来源）精确匹配到发出时的目的地；匹配不到的原样交给应用、记为未归属流量，不再猜。匹配前把 IPv4 映射的 IPv6 地址（`::ffff:a.b.c.d`）还原成 IPv4，避免服务端写法不同导致匹配不上。

原始目标、实际远端、关联三者的关系：调度器的 `origins` 表是（通道 id，发给出站的目的地）→（应用填写的目的地，连接记录）。出站负责让回包的来源等于"发给它的目的地"：VLESS/VMess/AnyTLS 按流、`NamesApart` 按单域名关联、DIRECT 按地址归属或单独的套接字。于是：

| 目标 | 发给出站的 | 回给应用的来源 |
|---|---|---|
| TUN + Fake-IP | 域名 | 应用发往的假 IP |
| TUN 真实 IP | 该 IP | 该 IP |
| SOCKS5 域名 | 域名 | 同一个域名（端口相同的写法） |
| SOCKS5 IP | 该 IP | 该 IP |
| 多个域名解析到同一 IP | 各自的域名 | 各自的假 IP / 域名 |

统计：回包的字节记到匹配到的那一行；匹配不到的进"未归属"总量，不会算到别的目的地。

## 验证

新增（全部 `[模拟测试]`）：

- `ferry-proxy/src/loopback_tests.rs::udp_replies_come_from_the_destination_they_answer_on_every_protocol`：DIRECT、Shadowsocks、Trojan、SOCKS5、VLESS、VMess、AnyTLS，每种 3 轮、每轮三个目的地先全部发出再收，按负载判断每个回包对应的目的地并断言来源完全相同。
- `ferry-core/src/dispatcher.rs::udp_replies_from_one_address_for_two_names_keep_their_names`（`full` 特性）：真实 DIRECT 全路径，TUN（假 IP + 真实 IP）和 SOCKS5（域名 + IP）两种入口，断言回包来源和每行的上传/下载字节。
- `ferry-core/src/dispatcher.rs::a_udp_reply_is_never_matched_to_a_destination_by_its_port`：不依赖 `full`，模拟分不清域名的出站，断言不按端口猜、晚到的回包不记到别的行。

测试辅助的改动：`loopback_tests.rs::v4` 和 `vmess.rs` 测试服务端把 `.test` 结尾的名字解析为 127.0.0.1（模拟多个域名同一地址）。没有改动或放宽原有断言。

## 性能

- 调度器回包路径：去掉了查不到时在锁内遍历整张表的回退，现在每个回包只有一次哈希查找。
- DIRECT 发送路径：每个包多一次短暂的 `std::sync::Mutex` 加锁和一次哈希查找（原来 IP 目标不加锁）；稳定状态下没有分配，不跨 await 持锁。接收路径新增的收件箱用 `poll_fn` 在轮询时短暂加锁，同样不跨 await 持锁。只有地址冲突的目的地才走单独套接字，它的回包多一次拷贝。
- `NamesApart` 的单域名关联：每个回包多一次域名 `Target` 的克隆（一个小的字符串分配）；这条路径原来就有每包的 `Bytes` 拷贝。

检查方式：读包路径代码、clippy 无新警告；没有做基准测量。

## 剩余限制

- `NamesApart` 的规则依赖"服务端把关联绑在第一个目的地上"（sing-box 是这样，见 a72413b 的互操作测试）。如果服务端是完全锥形 NAT，把同端口的另一个对端的包送进这个域名的关联，会被报告为这个域名。本项没有用 sing-box 复测（可选的 `FERRY_SING_BOX` 互操作测试未运行）。
- DIRECT 的地址归属表上限 1024，满了整表清空；清空后到同一地址的两个目的地重新决定归属，清空那一刻在途的回包可能被标成新的归属者。只在一个 DIRECT 通道用到超过 1024 个远端地址、且其中有冲突时才可能发生。
- 将来新增的出站如果不能让回包来源等于发出的目的地，它的回包会以真实来源交给应用并记为未归属（TUN 下应用通常会丢弃），不会被猜到别的目的地上。
