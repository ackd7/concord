# Concord

[English](README.md) | 简体中文

Concord 是一个使用 Rust 编写的代理内核。它兼容 Clash 配置文件，按规则通过策略组将连接路由到对应的出站协议，既可以独立运行，也可以通过控制 API 嵌入到客户端应用中。在已发布的对标 Go 内核 mihomo 与 `sing-box` 的基准测试中，Concord 平均吞吐量高出 16%、相同负载下 CPU 占用降低 31%、内存占用降低 56%；全部测试项中最差单项结果是在 Windows 虚拟机 TUN 模式下通过 SOCKS5 转发 UDP 时，每 GB 流量 CPU 占用比 `sing-box` 高 19.6%（详见[性能表现](#性能表现)）。此外，Concord 还内置了 mihomo 未提供的能力，包括兼容 Surge、Loon、Quantumult X 和 Stash 模块的 HTTPS 拦截（MITM），以及 NaiveProxy 和 Tsubasa v2 出站协议。

## 核心特性

- **兼容现有 Clash 配置，校验更严格。** 支持 Clash 规则、策略组（含 `smart`）、订阅提供者（providers）与 DNS。对于无法构建或不支持的节点，内核会将其隔离并输出结构化警告（可通过 `concord -t` 检查），不会导致整份配置加载失败。
- **HTTPS 拦截（MITM）与模块兼容** *（mihomo 未提供）*。支持对指定域名启用 MITM，提供请求头/URL/响应体改写（`jq` 过滤、Map Local、请求体 Mock）、QuickJS 脚本（`http-request`、`http-response`、`rule`、`dns`）、`URL-REGEX` / `USER-AGENT` / `SCRIPT` 规则、多种 REJECT 变体，并原生读取 Surge `.sgmodule`、Loon 插件、Quantumult X 片段与 Stash `.stoverride`。
- **丰富的协议覆盖与服务端入站。**
  - **出站协议**：Shadowsocks、ShadowsocksR、VMess、VLESS（含 REALITY）、Trojan、AnyTLS、Snell（最高 v6）、Hysteria、Hysteria2、TUIC、ShadowQUIC、mieru、WireGuard（含 AmneziaWG 选项）、OpenVPN、MASQUE、Tailscale、EasyTier、NaiveProxy *（mihomo 未提供）*、Tsubasa v2 *（mihomo 未提供）*、TrustTunnel、Gost relay、SSH、SOCKS5 与 HTTP；传输层支持 WebSocket、gRPC、HTTP/2、HTTPUpgrade、xhttp、ShadowTLS、JLS、gost-plugin 与 sing-mux，并支持 ECH 与浏览器 TLS 指纹。
  - **服务端入站**：同一可执行文件即可运行协议服务端（`listeners` 支持 Shadowsocks、VMess、VLESS Vision、Trojan、AnyTLS、TUIC、Hysteria2 伪装、TrustTunnel、MASQUE CONNECT-IP、ShadowTLS v1–v3、sing-mux 与 Mux.Cool）。
- **内置 TUN。** 在 macOS、Linux、Windows 与 Android 上统一使用纯 Rust 用户态 TCP/IP 协议栈（支持 CUBIC、Reno 与 BBR），同时提供 mixed、HTTP、SOCKS、redirect 与 TProxy 入站监听。
- **控制与嵌入 API。** 提供带实时流推送的 JSON-RPC 2.0 接口（详见 [`schema/api.json`](schema/api.json)）以及 Clash REST API，可直接对接 metacubexd、zashboard、yacd 等面板。

## Tsubasa 出站协议

本分支在 Concord 内核中原生实现了 [Tsubasa v2](https://github.com/AFK-in-RL/tsubasa) 出站支持（`type: tsubasa`）与 `tsubasa://` 分享链接导入/导出，通过 UDP 隧道承载多路复用的可靠 TCP 流与 UDP 数据报（Tsubasa 服务端需开启 `-streams`）。

已支持特性：
- Argon2id PSK 密钥派生、X25519 + AES-256-GCM 会话、`Cap312` 短帧头与 8128 包防重放窗口
- 后量子 ML-KEM-768 密钥交换（默认 `pq: true`）与 GF(256) 条带 FEC 纠删码恢复
- 外层混淆（`obfs: plain` / `obfs: tls`）与 QUIC 伪装（`look: quic`，含 `hello: browser` 模式）
- `tsubasa://` 订阅链接编解码，以及通过 `dialer-proxy` 进行链式代理

```yaml
proxies:
  - name: tsubasa-quic
    type: tsubasa
    server: server.example.com
    port: 443
    password: your-password
    look: quic
    sni: www.example.com
    hello: browser
    udp: true
```

完整配置项（`transport`、`obfs`、`look`、`sni`、`hello`、`keepalive`、`mtu`、`pq`）请参阅 [docs/config.yaml](docs/config.yaml)。

## 性能表现

| 平台与转发路径 | 对比对象 | 吞吐量 | CPU 占用 | 内存占用 | 最差单项结果 |
|---|---|---|---|---|---|
| Linux，SOCKS5 端口 | mihomo | +17% | -25% | -49% | `ss-aes128` 上传 CPU +3.1%（持平） |
| Linux，OpenVPN 出站 | mihomo | +51% | -53% | -53% | 无落后项 |
| Linux，WireGuard 出站 | mihomo | +29% | -40% | — | 无落后项 |
| Linux，TUN，`direct` | `sing-box` | +30% | -12% | -64% | UDP 请求/响应 CPU +19.4% |
| macOS，SOCKS5 端口 | mihomo | +11% | -35% | -67% | `direct` 新建连接速率 -7.8%（未计评） |
| macOS，TUN | `sing-box` | +2% | -11% | -46% | Shadowsocks 2022 下载吞吐 -4.9%（持平） |
| Windows（ARM64 虚拟机），TUN | `sing-box` | +5% | -13% | -67% | SOCKS5 UDP CPU +19.6% |
| Android（骁龙 888），`direct` | FlClash 内置 mihomo | — | -45% | -55% | 无落后项 |
| Android（骁龙 888），代理转发 | FlClash 内置 mihomo | — | -31% | -49% | 无落后项 |
| Android（骁龙 888），代理转发 | SFA（`sing-box`） | — | -43% | -45% | 无落后项 |
| Android 模拟器 | SFA（`sing-box`） | +10% | -15% | -42% | MTU 9000 上传吞吐 -3.7%（持平） |

表中数值为各行已发布测试项中 Concord 与对比对象比值的几何平均（含持平与落后项；文首汇总数据综合所有行，内存区间取节省较少的一端）。吞吐量与 CPU 覆盖字节吞吐、事务与新建连接，CPU 仅统计被测客户端内核自身开销（不含代理服务端），未计入延迟、公平性及手机链路受限速率。完整数据、测试方法及[尚未覆盖场景](docs/performance.md#not-covered-yet)请查看 [docs/performance.md](docs/performance.md)。

## 支持平台

| 平台 | 架构 | 产物形式 |
|---|---|---|
| macOS | arm64, x86_64 | 可执行文件 `concord` |
| Linux | arm64, x86_64 | 可执行文件 `concord` |
| Windows | arm64, x86_64 | 可执行文件 `concord.exe` |
| Android | arm64, armv7, x86_64 | 动态库 `libconcord.so` |

## 下载与校验

前往 [Releases](https://github.com/ackd7/concord/releases) 下载 `SHA256SUMS` 以及对应系统与 CPU 架构（x86_64 或 aarch64）的构建产物。每个目标同时提供独立可执行文件和附带许可证声明的压缩包。Linux 可按运行库选择 `linux-gnu`（glibc）或 `linux-musl`（musl）；macOS 构建需要 macOS 13 或更高版本。发布产物未签名，macOS 版本未经过公证。若标签包含重构建号（如 `v0.1.0+1`），文件名中会以点号表示（例如 `concord-v0.1.0.1-x86_64-unknown-linux-gnu` 及 `.tar.gz`）；Windows 可执行文件以 `.exe` 结尾、压缩包以 `.zip` 结尾。各版本变更记录见 [CHANGELOG.md](CHANGELOG.md)。

在 Linux 或 macOS 上，可运行 `shasum -a 256 <file>` 并与 `SHA256SUMS` 中对应行比对；在 Windows 上，可在 PowerShell 中运行 `Get-FileHash <file> -Algorithm SHA256`。请仅在摘要完全一致后使用。

在 Linux 和 macOS 上，请先运行 `chmod +x <file>` 赋予执行权限。在 macOS 上，通过浏览器下载的文件或解压出的可执行文件会被加上隔离属性导致 Gatekeeper 拦截，首次运行前可执行 `xattr -d com.apple.quarantine <file>` 移除隔离属性。

## 构建与运行

```sh
git clone https://github.com/ackd7/concord
cd concord
cargo build --release -p concord-desktop
target/release/concord run -c config.yaml
```

| 参数 | 说明 |
|---|---|
| `-c`, `--config <file>` | 要运行的 Clash 配置文件（默认为主目录下的 `config.yaml`） |
| `-d`, `--directory <dir>` | 主目录路径（默认为 `~/.config/concord`） |
| `-h`, `--help` | 打印帮助信息 |

如果只想校验配置文件而不启动运行，并输出 JSON 格式的警告，可执行 `concord -t -c <file>`（加上 `--android` 可按 Android 构建的加载方式校验）。

Windows 构建步骤、服务端运行方式、主目录结构、地理数据库（geodata）、热重载与控制面板配置见 [docs/usage.md](docs/usage.md)；配置文件全部字段说明见 [docs/config.yaml](docs/config.yaml)。

客户端应用也可以将 Concord 作为桌面端副进程或 Android `libconcord.so` 嵌入，并通过 JSON-RPC API 驱动，例如 [FlClash](https://github.com/chen08209/FlClash)。

## 兼容性

Concord 与 mihomo 的行为差异汇总在 [docs/compatibility.md](docs/compatibility.md)。

## 许可证

采用 GPL-3.0-or-later 协议发布，详见 [LICENSE](LICENSE)。参考或引用自其他项目的代码与设计列于 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。上游原仓库：[concord-net/concord](https://github.com/concord-net/concord)。
