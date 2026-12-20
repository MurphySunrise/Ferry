# P5-08 负载均衡下 UDP 会话逐包切换出口

状态：已修复，有回归测试。验证级别 `[模拟测试]`（调度器 `handle_udp` 全路径，节点是记录每个包经由哪个节点的回环模拟出站；没有真实节点，没有改系统设置）。

## 审查结论与代码是否相符

相符。另外核实了两点：

- Ferry 的 `load-balance` 只有轮流（round-robin）一种做法，没有 `consistent-hashing`、`sticky-sessions`。配置里写了 `strategy` 会在配置检查里提示"不生效"（`compat.rs`），本次没有新增策略。
- TCP 不受影响：TCP 连接只在建立时路由一次，本来就是"每个连接选一次"。

## 原因

`handle_udp` 对每个包都重新路由（`dispatcher.rs` 里 `self.route(...)`，这是 8.6"规则变化后重新评估已有 UDP 会话"的做法），路由到负载均衡组时 `Registry::choose` 每次都 `round_robin.fetch_add(1)`，于是同一个流的每个包都换下一个成员。之后 `UdpFlow::is` 发现节点变了，又把连接表里这一行结束、新开一行，所以连接列表里这个目的地也是一个包一行。

## 复现和修复前的结果

`dispatcher.rs` 里的新测试，规则 `DST-PORT,443,LB`，`LB = load-balance [node-a, node-b]`。修复前（`proxies.rs`、`dispatcher.rs` 为提交 131f845 的内容）：

| 测试 | 修复前实际 | 期望 |
|---|---|---|
| `a_udp_flow_keeps_the_exit_load_balancing_gave_it`：一个套接字连发 6 个包到 9.9.9.9:443 | `[node-a, node-b, node-a, node-b, node-a, node-b]` | 6 个都是同一个节点 |
| `a_pinned_udp_flow_survives_reloads_and_leaves_a_failed_node`：换一条仍指向 LB 的规则、再重载 | `[node-a, node-b, node-a, node-b]` | 4 个都是 node-b（流开始时分到的） |
| `concurrent_udp_flows_are_balanced_by_flow_not_by_packet`：64 个套接字并发各发 20 个包 | 失败于"a flow switched exits" | 每个流只有一个出口 |
| `a_long_lived_udp_flow_keeps_its_exit_across_reidentification`：40 个包，每 10 ms 重新识别一次进程 | 40 个包严格交替 a/b | 40 个都是 node-a |

## 修改

- `proxies.rs`：新增 `Registry::route_keeping(name, before)`。`before` 是这个流上次路由得到的链（`Resolved::chain`，节点在前、外层组在后）。路由走到负载均衡组时，如果这个组在 `before` 上，链里排在它前面的那个名字就是它当初分给这个流的成员；只要该成员仍是本组成员、仍能路由、所到节点最近一次测速没有失败，就直接用它，**不推进轮流计数**。否则按新流处理（照常轮流）。其余一切照 `route` 当场决定：选择组的当前选择、失败策略、不在 `before` 上的组。原来的 `route`、`walk`、`choose` 不变，内部改为调用带 `keep` 参数的版本（`route` 传空）。
- `dispatcher.rs`：
  - `route` 不变，新增 `route_keeping`（`route` 调它并传空链）。只有 UDP 每包路由时传入这个目的地现有 `UdpFlow` 的 `chains`；TCP、Ferry 自己的连接仍走 `route`。
  - `UdpFlow` 新增 `repick`：这个流所在节点的通道打不开（建立失败，或处于 3 秒的重试等待），下一个包不保留成员、按新流重新分；通道正常后清零。
  - 被外部关闭的流（API 关闭、组的选择或失败策略改变）不再保留成员。

## 流的标识和生命周期

流 = 协议 UDP + 应用的套接字（一个关联：源地址和端口，以及识别到的程序）+ 应用填写的一个目的地。用的就是原有的 `UdpFlow` 表（每个关联里按目的地一行），没有另加缓存，所以容量和回收沿用原来的上限：

- 每个关联最多 128 个目的地（`UDP_FLOWS_MAX`），满了把最久没数据的移出；
- 60 秒没有发出数据的目的地移出（`UDP_FLOW_IDLE`）；
- 关联本身的上限和回收不变（TUN 每个源套接字一个关联、空闲回收；SOCKS5 随 UDP ASSOCIATE 结束）。

表只在这个关联自己的任务里使用，不加锁；保留的成员是对 `UdpFlow::chains` 的借用，没有新的分配。

| 情况 | 已有的流 | 依据 |
|---|---|---|
| 正常 | 保持流开始时分到的成员 | 本项 |
| 规则变化后仍到同一个组 | 保持成员（规则照样每包重新评估，8.6 不变） | 测试 2 |
| 规则变化后到了别的策略 | 按新策略走（与原来相同） | `existing_associations_follow_rule_changes_and_tcp_keeps_its_route` |
| 配置重载、成员同名仍在组里 | 保持成员；节点对象是新的，所以开新通道、连接表换一行 | 测试 2 |
| 配置重载时关闭了连接（`close_all`） | 流被关闭，下一个包按新流分 | 与 TCP 一样被断开 |
| 成员被移出组 / 走不通 | 按新流分 | `route_keeping` |
| 成员测速失败（`last_delay == 0`） | 下一个包换到别的成员，之后留在那里；原成员恢复后不搬回 | 测试 2 |
| 成员服务器断了但还没测速 | 通道发送失败 → 重建失败 → 下一个包重新分；期间丢包（测试里最多 3 个） | 测试 2 |
| 组的选择、失败策略改变 | 链上有这个组的连接被关闭（原有行为），流重新开始 | `core.rs` 的 `close_where` |
| 网络变化 | 不关闭，保持成员；通道坏了按上面"服务器断了"处理 | 与 TCP 已建立的连接一样保持 |
| 所属程序变了 | 原有行为：这个关联的所有行结束，重新路由 | `udp_associations_are_identified_afresh` |
| 流空闲 60 秒或被挤出 128 的上限 | 下一个包按新流分 | 上限 |

TCP：仍然每个连接建立时选一次（测试 1 末尾断言两个 TCP 连接依次经过 node-a、node-b）。

## 验证

新增（全部 `[模拟测试]`）：

- `ferry-core/src/dispatcher.rs`：`a_udp_flow_keeps_the_exit_load_balancing_gave_it`（单流 6 包同一出口；同一套接字第二个目的地分到下一个成员，交错发送时各自不变；每个流一行、字节完整；TCP 仍逐连接轮流）、`a_pinned_udp_flow_survives_reloads_and_leaves_a_failed_node`（规则变化、重载、测速失败、服务器断开）、`concurrent_udp_flows_are_balanced_by_flow_not_by_packet`（4 线程，64 个关联×20 包，每个流一个出口，两个成员恰好各 32 个流——只有新流推进轮流计数）、`a_long_lived_udp_flow_keeps_its_exit_across_reidentification`。
- `ferry-core/src/proxies.rs`：`route_keeping_keeps_the_member_a_flow_was_balanced_to`（嵌套负载均衡组、从别的名字进入同一组、保留时不推进计数、成员失败只在内层重新分、选择组不被保留）。

测试辅助的改动：`UdpWorld` 增加了 `LB` 组和可以让节点"断开"的 `down` 列表（默认空，原有测试不受影响）。没有改动或放宽任何原有断言。

原有的多目的地测试 `one_udp_socket_to_several_destinations_is_routed_and_counted_per_destination`、`existing_associations_follow_rule_changes_and_tcp_keeps_its_route` 照常通过。

运行结果见本项报告；`cargo test --workspace --no-fail-fast` 时唯一失败的是第 07 项正在处理的 `a_port_shared_by_two_programs_matches_no_program_rule`（把 `dispatcher.rs` 换回提交时的版本、只保留第 07 项的改动，它同样失败，与本项无关）。

## 性能

每个包多一次本关联 `flows` 表的查找（原来就在同一循环里查过一次）。保留成员时直接返回，不再生成轮流顺序的 `Vec`，比原来少一次分配。没有新增锁，没有跨 await 持有锁。检查方式：读包路径的代码、clippy 无新警告；没有做基准测量。

## 剩余限制

- 节点"能连上但不转发"（静默丢包）且测速没发现时，流会一直留在它上面，直到测速失败、流空闲 60 秒或被关闭。原来逐包轮流时至少一半的包能到；现在是全有或全无。这是"流固定出口"本身的代价。
- 服务器断开到流被移走之间会丢几个包（取决于轮流落点，测试里不超过 3 个）。没有把通道失败记成节点测速失败，因为那会影响所有连接的状态显示和别的组的选择。
- 没有实现 `consistent-hashing` / `sticky-sessions`；流结束（空闲、被挤出、关闭）后再来的包可能分到另一个成员。
