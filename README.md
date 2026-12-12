# HomeNet Guard 家网卫士

一个**在你自己电脑上运行**的家庭网络安全体检工具：看看家里的路由器、光猫、摄像头、智能设备有没有明显的安全问题，网络有没有被劫持。

- 开源协议：[GNU AGPL-3.0-only](LICENSE)
- 当前状态：**MVP 开发中**（检测引擎与命令行版可用；桌面版尚未完成，见下文“项目状态”）

> 本软件只用于检测**你自己的**家庭网络。请不要用它扫描别人的网络。

---

## 它能检测什么

一次体检会依次运行下面几个模块，每一项结果都分为【紧急】【重要】【正常】【未检测】四级，并附上“发生了什么、有什么风险、怎么修”和原始证据。

| 模块 | 检测内容 |
| --- | --- |
| 设备发现 | 找出本网段内的所有设备（TCP 探测 + ARP 表、mDNS、SSDP/UPnP、NetBIOS），根据 MAC 厂商（离线 IEEE 数据库）、开放端口、设备描述识别设备类型；记住设备清单，下次体检时提醒**新出现的陌生设备**。 |
| 路由器与光猫 | 识别网关和上游光猫的品牌型号；检查管理页面是否只支持明文 HTTP、TR-069 端口是否开放；通过 UPnP/NAT-PMP 读取外网地址，判断是否处于运营商 NAT 之后；检查 IPv6 暴露情况。 |
| 网络暴露面 | 对每台设备做端口扫描（默认常用端口，深度模式全部 65535 个端口），识别危险服务：Telnet、FTP、VNC、ADB、Docker API、无需密码的 RTSP/Redis/MQTT 等、曾被僵尸网络大规模利用的端口、常见后门端口和疑似开放的 shell。UPnP 是否允许设备自动在公网开端口、目前开了哪些。 |
| WiFi 安全 | 当前 WiFi 的加密方式（WEP/WPA/WPA2/WPA3）、WPS 是否开启（Windows）、管理帧保护、附近是否有同名热点；可选地在本机评估 WiFi 密码强度（不保存、不上传）。 |
| 劫持与中间人 | **DNS**：本机 DNS 指向哪里、随机不存在域名是否被解析（DNS 纠错劫持）、发往保留地址的查询是否被代答（透明拦截）、常用网站的系统 DNS 结果与加密 DNS（DoH）是否一致并用证书验证。**HTTPS**：访问常用网站时证书是否被伪造、本机是否被装了会解密 HTTPS 的额外根证书。**HTTP**：明文网页是否被插入广告脚本或跳转。**局域网**：ARP 欺骗迹象、网关 MAC 变化、多余的（可能是恶意的）DHCP 服务器。 |
| 本软件自检 | 列出本次体检中本软件所有对外联网的明细，确认没有上传数据、没有监听端口。 |

## 我们的原则

1. **数据不出户**：所有扫描和分析都在你的电脑上完成。体检结果、设备清单只保存在本机，并且加密存储。
2. **默认零上传**：本软件没有任何遥测、统计、崩溃上报，不会把你的任何数据发给我们或第三方。为了做劫持检测需要访问少量外部地址，全部列在下面的“本软件的联网行为”中，每次体检后报告里也会逐条列出；加 `--no-internet` 可以关闭其中的大部分。
3. **无账号**：不需要注册、登录。
4. **只检测自己的网络**：引擎在代码层面限制只能主动探测本机所在的私有网段（见 `crates/hng-engine/src/scope.rs`），体检前必须确认“这是我自己的网络”。探测只读取公开的握手信息，**不尝试任何密码**，不读取设备上的数据，不修改任何设置。
5. **如实告知局限**：检测不到的就标为“未检测”，不夸大、不制造恐慌。红色结论需要强证据或多个独立的中等证据。

## 它检测不到什么

一款运行在普通电脑上的软件能力有限。以下情况本软件**无法**发现（与程序内 `OUT_OF_SCOPE` 列表一致）：

- 芯片、基带级后门，以及运营商上游骨干网的监听：软件层面无法检测。
- 已加密内容本身（HTTPS、加密聊天）：本软件不解密任何内容，只能看到连接的元数据。
- 手机、电脑操作系统内部的恶意软件：请配合使用终端安全软件。
- 只在特定时间出现、或只针对特定网站的劫持：一次体检可能错过，需要持续监控（计划中的第二阶段旁路设备）。
- 全屋设备的数据去向（发给了谁、发了多少）：桌面版看不到其他设备的流量，需要旁路设备。
- 固件内部的后门：需要固件分析（第三阶段）；目前只能通过开放端口和行为间接发现。

此外，**“没发现问题”不等于“绝对安全”**。开启了 AP 隔离的访客网络中的设备、深度休眠的设备可能发现不了。

## 项目状态（诚实版）

| 功能 | 状态 |
| --- | --- |
| 检测引擎（上表各模块） | ✅ 初版可用，持续修正误报/漏报 |
| 命令行版 `hng` | ✅ 可用 |
| HTML / JSON 报告导出 | ✅ 可用 |
| 桌面版（Windows / macOS 图形界面） | 🚧 开发中，尚未完成 |
| 路由器 / 光猫登录审计（默认密码、端口转发、DMZ、远程管理、TR-069 地址等） | ❌ 尚未完成，相关项显示为“未检测” |
| 公网探测节点（从互联网侧检测你家开放端口、IPv6 防火墙） | ❌ 尚未上线，相关项显示为“未检测” |
| 固件已知漏洞（CVE）数据库 | ✅ 初版：内置离线库（CVE List + CISA KEV，数据截至 2026-12-12，覆盖华为/中兴/烽火/TP-Link/小米/腾达/水星/华硕/网件/D-Link/TOTOLINK/新华三/锐捷等路由器与光猫）。不登录时读不到固件版本，只能按型号提示“可能受影响”；识别不出型号时显示“未检测” |
| 代码签名（Windows Authenticode / Apple 公证） | ❌ 尚无证书。下载的程序未签名，Windows 会出现 SmartScreen 提示，macOS 会被 Gatekeeper 拦截 |

## 命令行用法

```text
hng scan [选项]          对当前所在的家庭网络做一次体检
hng wipe [--data-dir 目录]   彻底删除本软件在本机保存的所有数据
```

`hng scan` 的选项：

| 选项 | 说明 |
| --- | --- |
| `--yes-this-is-my-network` | 确认这是你自己的网络（不加时会交互式询问；非交互环境必须加） |
| `--deep` | 深度体检：扫描全部 65535 个端口（约 15 分钟） |
| `--no-internet` | 不做需要访问外部网站的检测（DoH 比对、HTTPS 证书检测、HTTP 注入检测标为未检测） |
| `--wifi-password` | 交互式输入 WiFi 密码以评估强度（只在内存中评估，用后清零） |
| `--html 文件` | 导出 HTML 报告（可在浏览器中打印为 PDF） |
| `--json 文件` | 导出 JSON 报告 |
| `--json-stdout` | 只把 JSON 输出到标准输出 |
| `--data-dir 目录` | 本地数据目录（默认在用户目录下） |

示例：

```sh
hng scan --html 体检报告.html
```

**关于管理员权限**：日常使用不需要管理员/root 权限。只有“恶意 DHCP 服务器检测”需要绑定系统的 DHCP 客户端端口（UDP 68），普通权限下该项会显示为“未检测”；如需这一项，可用管理员权限运行。

## 从源码构建

需要 [Rust](https://www.rust-lang.org/tools/install) 1.80 或更新版本（stable）。

```sh
git clone https://github.com/injjngg-lab/homenet-guard.git
cd homenet-guard
cargo build --release -p hng-cli
# 生成的程序：target/release/hng（Windows 为 target\release\hng.exe）
```

开发时常用：

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check      # 许可证与依赖来源检查（需 cargo install cargo-deny）
cargo audit           # 已知漏洞检查（需 cargo install cargo-audit）
```

桌面版（开发中）将位于 `apps/desktop/`，基于 Tauri 2，构建方式届时在此补充。

发布包由 GitHub Actions 构建（见 `.github/workflows/release.yml`），附带 `SHA256SUMS` 和 GitHub 构建来源证明，可用以下命令核验：

```sh
sha256sum -c SHA256SUMS
gh attestation verify <下载的文件> --repo injjngg-lab/homenet-guard
```

## 本软件的联网行为

除了扫描你自己的局域网，本软件在一次体检中只会主动连接以下外部地址，**全部用于检测，不发送你的任何个人数据**。每次体检的报告中都有“本软件联网记录”，逐条列出实际发生的连接。本软件**不监听任何网络端口**。

### 1. 加密 DNS（DoH）服务器 —— DNS 劫持比对

来源：`crates/hng-engine/src/dnscheck.rs` 中的 `DOH_SERVERS`。按顺序尝试，前一个成功就不再访问后面的：

| 地址 | 域名 | 运营方 |
| --- | --- | --- |
| 223.5.5.5:443 | dns.alidns.com | 阿里公共 DNS |
| 1.12.12.12:443 | doh.pub | 腾讯 DNSPod |
| 1.1.1.1:443 | cloudflare-dns.com | Cloudflare |

用途：用加密、防篡改的 DNS 查询下面“比对域名”的真实地址，与你的系统 DNS 结果对比。发送的内容只是这些公开网站的域名查询。`--no-internet` 时不访问。

### 2. 比对域名 —— DNS 结果是否被篡改

来源：`dnscheck.rs` 中的 `COMPARE_DOMAINS`：

`www.baidu.com`、`www.qq.com`、`www.taobao.com`、`www.jd.com`、`www.alipay.com`、`www.icbc.com.cn`、`www.ccb.com`、`www.apple.com`、`www.microsoft.com`、`github.com`

用途：分别通过你的系统 DNS 服务器和上面的 DoH 查询这些域名。两者结果不一致时，会对系统 DNS 给出的 IP 发起一次 TLS 握手（443 端口，只握手不发送数据），用证书判断它是正常的 CDN 差异还是冒充的服务器。`--no-internet` 时不做。

### 3. HTTPS 证书检测站点 —— TLS 中间人检测

来源：`crates/hng-engine/src/tlscheck.rs` 中的 `TLS_SITES`：

`www.baidu.com`、`www.qq.com`、`www.taobao.com`、`www.jd.com`、`www.alipay.com`、`www.icbc.com.cn`、`www.apple.com`、`www.microsoft.com`、`github.com`、`www.bing.com`

用途：对每个站点做一次 TLS 握手（**只握手，不发送任何 HTTP 请求或数据**），拿到证书链后分别用内置的 Mozilla 根证书库和本机系统根证书库校验，判断是否有人伪造证书、本机是否被装了额外的根证书。`--no-internet` 时不做。

### 4. HTTP 联网检测页面 —— 明文流量注入检测

来源：`crates/hng-engine/src/httpinject.rs` 中的 `PROBES`（各大厂商用于“是否联网”判断的固定页面，内容长期不变）：

| 地址 | 提供方 |
| --- | --- |
| http://www.msftconnecttest.com/connecttest.txt | 微软 |
| http://detectportal.firefox.com/success.txt | Mozilla |
| http://captive.apple.com/hotspot-detect.html | 苹果 |
| http://connect.rom.miui.com/generate_204 | 小米 |

用途：用普通的 HTTP GET 读取这些页面（最多 64 KB），比对内容是否被插入脚本或被跳转。请求中不含任何个人信息或标识符。`--no-internet` 时不做。

### 5. DNS 劫持探针（即使加了 `--no-internet` 也会进行）

- **你的系统 DNS 服务器**（可能是路由器，也可能是运营商或公共 DNS）：每个服务器查询一个随机生成、不存在的域名（形如 `hng-<20 位随机字符>.com`），看它是否老实地回答“不存在”。
- **198.51.100.53:53**：这是 RFC 5737 规定的文档保留地址（TEST-NET-2），互联网上不存在这台服务器。向它发送一次 `www.baidu.com` 的 DNS 查询：正常情况下不会有任何回应；如果收到回应，说明路由器、光猫或运营商在透明拦截你的 DNS 请求。

### 6. 系统 DNS 解析

访问上面第 3、4 项的域名前，会通过你的系统 DNS 解析域名，这和普通上网时一样。

### 不会联网的部分

- MAC 厂商数据库是内置的离线数据，不联网查询。
- 没有自动更新、没有遥测、没有崩溃上报、没有广告。
- 局域网扫描严格限定在本机所在的私有网段内。唯一的例外是“上游光猫识别”：当路由器后面还有一台光猫时，会尝试连接 `192.168.1.1`、`192.168.0.1`、`192.168.100.1`、`192.168.1.254` 这几个常见的光猫管理地址（80 端口）；若有回应，再对它检查约 10 个光猫常见端口（如 Telnet、TR-069 的 7547）。它们都是私有地址，只存在于你家内部，不经过互联网。

## 安全问题反馈

发现安全漏洞请**不要**公开提 Issue，请按 [SECURITY.md](SECURITY.md) 私下报告。

## 更多文档

- [架构说明](docs/ARCHITECTURE.md)：模块与源文件对应关系、检测范围边界、权限模型、本地存储。
- [模糊测试](docs/FUZZING.md)：对所有不可信输入解析器做 cargo-fuzz 模糊测试的方法与目标一览。

## 许可证

本项目以 [GNU Affero General Public License v3.0 only](LICENSE)（AGPL-3.0-only）发布。你可以自由使用、研究、修改和分发本软件；如果你修改后通过网络向他人提供服务，也需要按 AGPL 向用户提供修改后的源代码。
