# P5-07 跨进程 UDP 归属识别测试失败

状态：已修复，有回归测试。验证级别 `[模拟测试]`（受限环境用 `sandbox-exec` 对测试进程本身模拟，不改系统；没有 root，特权服务下的情况只来自文档和代码阅读，见最后一节）。本机：macOS 26.4，普通用户（uid 502）。

## 审查结论与代码是否相符

部分相符。四个测试在本机普通环境下单独、整体各跑 3 次都通过；在"不许查看其他进程信息"的沙箱里**恰好**这四个失败、其余全部通过（与审查的 4 失败一致）。审查环境具体是什么无法确认，下面的表说明哪种条件会造成哪种失败。

调查中另外找到三个真实问题（不只是测试问题），都已修：

1. **识别不出程序时会掉到直连**：`PROCESS-NAME,X,PROXY` + `MATCH,DIRECT`，连接的程序因权限、沙箱或端口共享认不出来时，程序规则被跳过，连接按 `MATCH,DIRECT` 直连。X 的流量因此可能直连出去。
2. **UDP 关联的定期复查会用换主人之前的套接字表**：复查接受"本周期最后五分之一内"读的表，那份表可能早于新主人的这个包；端口在两者之间换了主人时，新程序的包按**旧主人**的规则走（复现见下）。`15.8` 原来写的"从不沿用旧主人"不成立。
3. **另一用户的进程无法核对 PID 复用**：普通用户对 root 进程 `proc_pidinfo` 被拒（EPERM），但 `proc_pidpath` 能读到路径，于是这类进程被当成"已识别"，而启动时间未知，PID 复用检查被跳过。

## 四个测试依赖什么

| 测试 | 第二个进程怎么来 | 依赖 |
|---|---|---|
| `process::a_shared_port_is_ambiguous_only_between_different_programs` | 重新执行测试程序本身跑忽略的 `helper_hold_udp_port`（`SO_REUSEPORT` 绑同一端口）；再把测试程序复制到临时目录改名 `ferry-other-program` 后执行 | 执行测试程序和临时目录里的副本；写临时目录；读 `net.inet.udp.pcblist_n`；对子进程 `proc_pidinfo`/`proc_pidpath` |
| `process::a_socket_handed_to_a_child_is_reported_for_the_process_using_it` | `/bin/sh` 继承一个已连接的 UDP 描述符并发一个包 | 执行 `/bin/sh`；读套接字表（`so_last_pid` 是最后使用者）；查子进程信息 |
| `dispatcher::a_port_shared_by_two_programs_matches_no_program_rule` | 同第一行的副本程序 | 同第一行 |
| `dispatcher::a_port_taken_over_by_another_program_does_not_keep_the_old_attribution` | 同上 | 同上，另有 100 ms 复查周期的时序 |

## 复现：条件 × 测试（修复前）

二进制拷到临时目录，在 `sandbox-exec -f <profile>` 下运行（只限制这个测试进程及其子进程）。

| 条件（沙箱规则） | 四个测试 | 失败方式 | 整套 ferry-core（修复前 282 个） |
|---|---|---|---|
| 普通环境 / `env -i` 清空环境变量 | 4 通过 | — | 全部通过 |
| 只许查看自己：`(deny process-info*)(allow process-info* (target self))` | **4 失败** | 第二个进程被识别成 `Denied`（无名字）或 `Ambiguous[自己, "?"]`：共享端口测试 panic 在"同一程序两个进程"；交给子进程的测试得到 `Denied(pid=子进程)`；接管测试得到 DIRECT 而不是 node-b | **268 通过、4 失败**，正好是这四个 |
| 只许查看同一沙箱：`(allow process-info* (target same-sandbox))` | 4 通过 | — | — |
| 禁止读 `net.inet` sysctl | 4 失败 | 自己的套接字也找不到（`Unknown`） | 14 个失败，`its_own_connection_coming_back_through_tun` 一直等待（手动停止） |
| 禁止执行（只许执行测试程序本身） | 4 失败 | 启动辅助进程时 panic（`spawn` 失败） | 未跑全套 |
| 禁止执行临时目录里的文件 | 3 失败 | 启动副本时 panic；交给子进程的测试通过 | — |
| 禁止写临时目录 | 3 失败 | 复制副本时 panic | 很多无关测试也失败（临时目录） |

结论：与审查结果吻合的只有"不能查看其他进程信息"这一种。这是**环境**限制，产品代码在这种条件下给出的 `Denied`/`Ambiguous` 本身是对的（不把认不出的进程当成已知进程）；测试只认"能看见"的分支，所以失败。

## 修复前的实际结果（问题 1–3）

- 问题 1：`a_port_shared_by_two_programs_matches_no_program_rule` 原断言就是"Ambiguous → 走 `MATCH,DIRECT`"。在"只许查看自己"的沙箱里，接管测试中新主人是 `Denied` → 同样直连。
- 问题 2：新测试 `a_reading_from_before_a_takeover_is_not_used_for_the_new_owners_packets`，修复前（普通环境）：`left: "node-a"  right: "node-b"`，新程序的包走了旧主人的规则。
- 问题 3：普通用户查 pid 1（root 的 launchd）：`proc_pidinfo` EPERM、`proc_pidpath` 成功、`proc_name` EPERM（`examples/process_visibility.rs` 输出）。代码据此返回 `Found` 且 `start: None`。

## 修改

`process.rs`
- `Identity::Unavailable`：套接字表本身读不了（sysctl 被拒）。原来读失败等于空表，结果是 `Unknown`（"没人"），与"查不了"混在一起。调度器把它映射到已有的 `ProcessState::Denied`（不改界面和 API 的状态值）。
- 进程启动时间：`proc_pidinfo` 被拒时改从 `sysctl kern.proc.pid` 读（任何用户都可读，`ps` 用的就是它），PID 复用检查对另一用户的进程也生效。偏移按 64 位 `struct kinfo_proc` 写死，有长度和 pid 校验，测试 `the_start_time_of_a_process_is_read_the_same_both_ways` 对照 `proc_pidinfo` 检查。两种都读不到启动时间时，进程报 `Denied` 且不给名字和路径。
- `Identity::Denied` 的文档改为包括沙箱和启动时间未知。

`rules.rs`（问题 1，沿用第 01 项的机制）
- `MatchInput::process_hidden`：连接后面确有程序但认不准（`Denied`、`Ambiguous`）。此时程序条件不再是"未决、跳过"，而是"待定"：连接最终要直连、且前面的程序规则指向的策略现在不是直连时，拒绝，原因是新的 `PROGRAM_HOLD_TARGET`（"（无法确定程序）"，loader 注册成拒绝并带中文说明）。
- 表里根本没有对应套接字（`Unknown`：局域网来的连接、套接字已关闭）时行为不变，照常往下走。
- 用户写的 DIRECT 不受影响：程序规则本身指向 DIRECT、或最终规则不是直连时都不拒绝。

`dispatcher.rs`
- 构造 `MatchInput` 时按 `process_state` 设 `process_hidden`；`Identity::Unavailable` → `Denied`。
- 问题 2：UDP 关联的定期复查也只接受**这个包到达之后**开始的表读取（`since = Instant::now()`），同时到达的复查仍共享一次读取。

测试（四个原测试）
- `process::tests::sees_other_processes()`：起一个 `/bin/sleep`，按查套接字主人的同一路径（`describe`）看能否认出，输出 `[probe] another process of this user can be named: true/false (...)`。不靠环境变量。
- 能看见时：断言与原来相同（真实 pid、程序名、`ferry-other-program`、node-b）。看不见时：断言明确状态——同端口两进程为 `Ambiguous` 且对方无名字（不当成同一程序）；交给子进程的套接字为 `Denied`，pid 仍是子进程；接管后为 `Denied(pid=新主人)`，包被拒绝，从不走 node-a。
- 辅助进程起不来时给出明确的 panic 原因（"this environment cannot run a second program …"），不是笼统的 `unwrap`。

### 改掉的旧断言

没有删测试、没有加忽略标记。改了两处断言，它们断言的正是要修的行为：
- `a_port_shared_by_two_programs_matches_no_program_rule`：原来断言 Ambiguous 时走 `MATCH,DIRECT`；现在断言被拒绝（`（无法确定程序）`，规则 `PROCESS-NAME`），且两个候选都列出；另加一段：最后一条规则是 `MATCH,node-b` 时照常走 node-b。
- `a_port_taken_over_…`：原来允许换主人后第一轮为 DIRECT（"无人"）；读取改为包到达之后，第一轮就必须是新主人的结果（断言变严）。

## 验证

- 普通环境：`cargo test -p ferry-core` 286 通过；`--no-default-features` 217 通过；`cargo test --workspace` 636 通过、0 失败、31 忽略（P5.2 改动还原后的最终一次）。
- 沙箱"只许查看自己"：整套 ferry-core 全部通过（还原前那次为 303/0），四个测试走"看不见"分支。"只许查看同一沙箱"、`env -i`：全部通过。
- 仍会失败的环境：禁止执行临时目录里的副本（辅助进程起不来，4 个测试明确 panic）；禁止写临时目录（大量无关测试同样失败）；禁止读套接字表（所有进程识别测试失败，本项未处理）。
- 新增：`rules::tests::a_program_that_cannot_be_named_does_not_fall_through_to_direct`、`process::tests::the_start_time_of_a_process_is_read_the_same_both_ways`、`dispatcher::tests::a_reading_from_before_a_takeover_is_not_used_for_the_new_owners_packets`。
- `Unavailable` 路径：示例在"禁止读 sysctl"沙箱下输出 `identify … Unavailable`；它到 `Denied`/规则待定的映射有规则引擎单元测试，但**没有**在该沙箱下做端到端的连接测试。

## 不能可靠确定时的结果

| 情况 | 结果 | 程序规则 |
|---|---|---|
| 一个程序（可能多个进程） | `Found` | 正常匹配 |
| 不同程序共用端口，或有一方认不出 | `Ambiguous`（列出全部，认不出的为 `?`） | 不匹配；若会掉到直连则拒绝 |
| 另一用户的进程（普通用户），能读路径和启动时间 | `Found` | 正常匹配 |
| 进程信息被拒（沙箱）或启动时间读不到 | `Denied`（有 pid，无名字） | 同上：不匹配，掉到直连则拒绝 |
| 只有短名（路径被拒、启动时间可读） | `Denied` + 短名 | PROCESS-NAME 按短名判断；PATH 类待定 |
| 套接字表读不了 | `Denied`（无 pid） | 同上 |
| 表里没有对应套接字、或最后使用者已退出 | `Unknown` | 不匹配，照常往下（与原来相同） |

PID 复用：表读取时刻之后启动的进程不算；启动时间读不到时不命名。进程信息不缓存，每次查询现查；表读取共享但必须晚于连接（UDP 复查为晚于当前包）。

## 性能

`cargo test --release … --ignored lookup_cost socket_scan_cost`，修复前（HEAD 源码单独编译）/ 修复后各 3 轮：
- 查自己的 TCP 连接：119 / 133 / 112 µs → 121 / 117 / 108 µs；UDP：34.5 / 34.7 / 34.9 µs → 34.1 / 34.5 / 34.1 µs。无可测变化。
- 新路径：作为普通用户描述 pid 1（走 `kern.proc.pid`）6.3–7.2 µs/次，其中 `kern.proc.pid` 4.8 µs。只在 `proc_pidinfo` 被拒时多这一次。
- UDP 复查改为必须新读表：本机一次 UDP 表读取约 34 µs（23 个套接字）。每个关联每 5 s 至多一次；按此推算 1000 个活动关联最坏每秒约 200 次读取、约 7 ms CPU。这是**推算，未实测**大规模关联。
- 规则引擎：只在"程序认不准"的分支多一个判断，未单独测量。

## 系统限制与适用条件

最小演示：`cargo run -p ferry-core --example process_visibility`（只查本例自己建的套接字、自己的子进程和 pid 1）。本机实测（普通用户）：
- 套接字表（`pcblist_n`）任何用户都可读，含其他用户的套接字和 `so_last_pid`/`so_e_pid`。
- 同一用户的进程：`proc_pidinfo`、`proc_pidpath`、`proc_name` 都可读。
- root 的进程：`proc_pidinfo`、`proc_name` EPERM；`proc_pidpath` 可读；`kern.proc.pid` 可读（启动时间、uid）。
- 沙箱可以连自己的子进程都不许查（同一用户也一样）；`kern.proc.pid` 在测试的沙箱里仍可读。
- 套接字是"最后使用者"记账：父进程建、子进程用，报子进程；子进程退出后报 `Unknown`，直到父进程再用它。委托套接字（`so_e_pid`）需要系统助手的特权，只有手工构造记录的单元测试。

**特权服务（root）未测试**，以下来自代码阅读和 Apple 的 `libproc` 文档：root 下 `proc_pidinfo` 对所有进程可用，不会出现 `Denied`，PID 复用检查总是有效；TUN 开启时内核以 root 运行，所以 TUN 下主要剩 `Ambiguous` 和 `Unknown`。只测了 macOS 26.4；记录结构按每条记录自带的长度遍历，`kinfo_proc` 偏移有校验，其他版本未验证。

## 需要用户决定

- `Ambiguous` 现在一律按"可能是规则里的程序"处理：两个都不是 X 的程序共用端口、最后会直连时也会被拒。可以改成只在候选里有 X 或有认不出的候选时才拒，需要把候选名字传给规则引擎。
- 短名（`proc_name`，最长 32 字节，可能被截断）仍可匹配 `PROCESS-NAME`（原有行为，本项未改）。
