<p align="center">
  <img src="gui/src-tauri/icons/128x128@2x.png" width="96" alt="Ferry">
</p>

<h1 align="center">Ferry</h1>

<p align="center"><strong>给不同应用选不同的线路，看清每条连接实际走了哪里。</strong></p>
<p align="center">macOS · Rust 内核 · Tauri 桌面客户端 · 开发预览版</p>

工作应用需要稳定的出口，视频会议更在意延迟，家里的 NAS 又想保持直连。Ferry 让这些规则在同一台 Mac 上同时生效，切换日常线路时不用反复改全局设置。

## 它能解决什么问题？

| 你遇到的情况 | Ferry 的做法 |
| --- | --- |
| 换个浏览节点，工作应用也跟着换了出口 | 按进程、域名或网段指定节点或策略组。自定义规则优先于订阅规则，更新订阅后仍然保留。 |
| 指定线路失效，担心应用悄悄改走直连 | 对支持出口保护的应用，核对节点配置。原出口消失或配置改变时，阻止匹配的连接，等待重新确认。 |
| 浏览器能用代理，语音或视频仍然卡顿 | 用 TUN 接管不读取系统代理的流量。对绑定物理网卡的连接，可用严格模式按程序或目标补充接管，再检查 UDP 是否有回包。 |
| 节点域名有多个入口，某个地址偶尔很慢 | 比较候选地址的连接表现，保留可用的选择，减少因小幅延迟波动导致的频繁切换。 |
| 代理开着，却不知道规则有没有生效 | 在「连接」里按程序、协议、规则或出口筛选，查看实际节点、接管方式及双向流量。 |
| 退出代理后，原来的网络设置丢了 | 接管前记录各网络服务的代理设置，默认避开已有代理。关闭时按记录恢复，卸载遇到未完成的恢复操作会保留记录供重试。 |

## 与主流代理软件相比，Ferry 优化了什么？

[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev) 内置 Mihomo。它的[自动选择](https://wiki.metacubex.one/config/proxy-groups/url-test/)和 [sing-box 的 URLTest](https://sing-box.sagernet.org/configuration/outbound/urltest/) 都可以在多个节点之间择优。[Surge 的智能策略组](https://manual.nssurge.com/policy-groups/smart.html)还会参考真实连接质量。Ferry 重点处理三个更具体的问题。

### 选定一个节点后，能不能只换入口？

**可以，前提是节点域名解析出了多个 IP。** 比如同一节点有三个入口，晚高峰其中一个开始丢包。Ferry 会结合各入口的延迟、抖动、成功率和实际连接结果，为新连接挑选地址。你可以在「代理」页查看每个地址的表现和切换原因，无需把同一节点拆成多条配置。

当前入口仍可用时，只有同一个候选地址连续两轮的[综合评分](crates/ferry-common/src/net/quality.rs)都比当前入口低至少 15%，且每轮相差至少 15 毫秒，Ferry 才会切换。这样可以避免因短时波动频繁换入口。当前入口失败时，Ferry 可以直接换到可用的备选地址。

### 开了虚拟网卡，为什么有些 UDP 连接仍然绕过去？

[Mihomo 的 TUN](https://wiki.metacubex.one/config/inbound/tun/) 和 [Surge 的增强模式](https://manual.nssurge.com/features/enhanced-mode.html) 都能接管不使用系统代理的流量。但应用如果把连接绑定到物理网卡地址，单靠默认路由可能接不住。

Ferry 的 macOS 严格模式会[每秒检查所选程序的 IPv4 端口](crates/ferry-core/src/strict.rs)，用系统防火墙将符合条件的流量引入 TUN。应用重连换了源端口，规则会跟着更新。扫描有时间差，归属不明的共享端口不会按程序强行接管。

在「连接」页找到对应的 UDP 记录，查看接管方式是「TUN（路由）」还是「TUN（严格模式）」，再核对实际出口和收发字节数，就能判断这条连接有没有收到回包。

### 订阅更新后，同名节点还是原来那个吗？

[按程序分流](https://manual.nssurge.com/rules/process.html)可以指定应用使用哪条策略。对支持出口保护的应用，Ferry 还会[核对已确认的节点配置](crates/ferry-core/src/exits.rs)。例如节点仍叫「工作线路」，但订阅把服务器地址换了，Ferry 会阻止匹配的新连接，等你重新确认。检查的是节点配置，服务商在后台更换公网出口 IP 未必会触发提示。

以上对比针对公开文档描述的功能和 Ferry 当前实现。尚未进行同一设备、同一线路下的横向性能测试，无法据此判断哪款软件更快或更省内存。

## 第一次使用

1. 在「订阅」导入自己的 Clash 格式订阅链接或本地 YAML 文件，检查兼容性提示。Ferry 不提供节点或订阅。
2. 在「代理」选择日常线路，在「规则 → 自定义规则」为需要单独分流的应用或目标添加规则。
3. 在「概览」开启系统代理。打开目标应用发起一次新连接，到「连接」核对命中的规则和出口。
4. 如果找不到这条连接，再考虑 TUN。它需要管理员服务，会修改系统路由和 DNS。严格模式还会使用系统防火墙，建议只选择需要接管的程序或目标。

例如，想让家中 NAS 直连、工作域名走指定策略组，可以添加下面两行。请把示例地址、域名和组名换成自己的值。

```text
IP-CIDR,192.168.1.20/32,DIRECT,no-resolve
DOMAIN-SUFFIX,example.com,工作线路
```

**使用边界**　出口保护只覆盖已进入 Ferry 且能被识别的连接。固定节点不保证服务商始终分配同一个公网 IP。部分跨进程 UDP 在普通权限下无法确认归属，严格模式也不能保证接管所有流量。重要业务请先验证实际出口和断线时的行为。

## 从源码构建

在 Apple Silicon Mac 上使用 Xcode 命令行工具、Rust 1.95.0 和 Python 3。界面资源已包含在仓库内。以下命令从仓库根目录运行，首次构建需要下载依赖。

```sh
export CARGO_TARGET_DIR="$HOME/Library/Caches/Ferry/target"
cargo fetch --locked
bash scripts/bundle.sh
```

生成的 `dist/Ferry.app` 使用本机临时签名。重新打包前请备份同名应用，构建脚本会重建这个目录。

<details>
<summary>运行回归测试</summary>

```sh
export CARGO_TARGET_DIR="$HOME/Library/Caches/Ferry/target"
cargo test --locked --workspace --no-fail-fast
cargo test --locked -p ferry-core --lib service::tests
```

服务测试在临时目录中模拟系统服务的停止、延迟写入和失败重试，不会安装管理员服务。

</details>
