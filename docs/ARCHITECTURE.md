# HomeNet Guard 架构说明

本文面向代码审计者和贡献者，说明代码结构、检测范围边界、权限模型和数据存储方式。

## 总体结构

```
homenet-guard/
├── crates/
│   ├── hng-engine/     检测引擎（库）。所有检测逻辑都在这里，界面层只调用 scan::run
│   └── hng-cli/        命令行版，二进制名 hng
├── apps/desktop/       桌面版（Tauri 2，开发中）：src-tauri/ 为 Rust 外壳，ui/ 为静态前端
├── scripts/            数据生成脚本（build_oui.py：IEEE OUI → 内置离线表；build_fwvuln.py：CVE List + CISA KEV → 路由器/光猫固件漏洞表）
├── deny.toml           cargo-deny 配置（许可证、依赖来源、漏洞）
└── .github/workflows/  CI（ci.yml）与发布（release.yml）
```

命令行版和桌面版共用同一个引擎：`hng_engine::scan::run(options, progress, store_dir) -> Report`。

## 一次体检的流程

`crates/hng-engine/src/scan.rs` 中的 `run`：

1. 检查用户已确认“这是我自己的网络”（`Options::confirmed_own_network`），否则直接拒绝；
2. 读取本机网络环境（网卡、网段、网关、DNS、ARP 表），据此建立安全边界 `Scope`；
3. 设备发现 → 端口与服务扫描 → 设备识别；
4. 上游光猫探测（若网关本身不是光猫）；
5. 并行运行网络级检测：UPnP、DNS、TLS、HTTP 注入、WiFi、DHCP；
6. 与本地加密存储中的历史对比（陌生设备、网关 MAC 变化）；
7. 危险服务判定、评分、排序，生成 `Report`（含“本软件联网记录”与“检测不到的内容”）。

## 模块与源文件

| 模块 | 源文件（`crates/hng-engine/src/`） | 说明 |
| --- | --- | --- |
| 总流程 | `scan.rs` | 编排各模块；`OUT_OF_SCOPE` 列出检测不到的内容 |
| 运行上下文 | `context.rs` | 选项、安全边界、联网记录（netlog）、进度回调 |
| 安全边界 | `scope.rs` | 只允许主动探测本机所在私有网段，见下文 |
| 本机网络 | `netinfo.rs` | 网卡、网段、网关、DNS、ARP 邻居表 |
| 设备发现（模块 1） | `discovery.rs`、`oui.rs`、`identify.rs` | TCP 探测 + ARP、mDNS、SSDP/UPnP、NetBIOS；离线 MAC 厂商表；打分制设备识别 |
| 路由器与光猫（模块 2） | `gateway.rs`、`upnp.rs`、`fwvuln.rs` | 品牌型号、上游光猫、管理页 HTTP、TR-069、NAT/CGNAT、IPv6；UPnP IGD / NAT-PMP 只读查询；离线固件已知漏洞查询（GW-CVE，见下文） |
| 网络暴露面（模块 3） | `portscan.rs`、`exposure.rs` | TCP 全连接扫描与轻量协议探测；危险服务与后门特征判定 |
| WiFi 安全（模块 4） | `wifi.rs` | Windows wlanapi（信息元素解析）/ Linux nmcli / macOS system_profiler；密码强度（zxcvbn） |
| 劫持与中间人（模块 5） | `dnscheck.rs`、`dnsmsg.rs`、`tlscheck.rs`、`httpinject.rs`、`lanmitm.rs` | DNS 劫持/拦截/篡改、TLS 证书伪造与额外根证书、HTTP 注入、ARP 欺骗、恶意 DHCP |
| 一键修复 | `remedy/actions.rs`、`remedy/apply.rs`、`remedy/local.rs`、`remedy/router_fix.rs` | 由报告推导修复计划；逐项确认 → 修改前自检 → 加密备份 → 逐项修改并自检（失败立即还原并停止）→ 只复查相关检测 → 一键回滚。见下文 |
| 结果模型与评分 | `model.rs`、`score.rs` | `Finding`/`Report`；证据分级；“短板优先”评分 |
| 报告导出 | `report.rs` | 自包含 HTML（严格 CSP，所有设备返回内容均转义）与 JSON |
| 本地存储 | `store.rs` | ChaCha20-Poly1305 加密的历史状态 |
| 基础设施 | `http.rs`、`util.rs` | 极简 HTTP/1.1 客户端（连指定 IP、不跟随跳转、限大小与超时）；时间、MAC、子进程、文本清洗 |

命令行入口：`crates/hng-cli/src/main.rs`（`hng scan`、`hng fix`、`hng wipe`）。

## 固件已知漏洞（GW-CVE）

`fwvuln.rs` 查询内置的 `data/fwvuln.json.gz`（约 350 KB，7353 条 CVE，数据截至 2026-12-12；来源、许可与重建方法见 `crates/hng-engine/data/fwvuln.SOURCES.md`）。扫描时完全离线。

- 型号来源：网关/上游光猫的 UPnP 描述（`Device.model`、IGD modelName）、管理页面标题等；品牌必须一致、型号归一化（大写、去掉品牌名/`TL-`/`ZXHN`/`EchoLife` 前缀、括号与硬件版本号）后完全相同才算命中。只写了厂商、没写具体型号的记录一律不报。
- 可信度：`Exact`（CNA 结构化版本表达式明确包含当前固件版本）、`ModelOnly`（不知道固件版本）、`Possible`（版本格式无法比较，或型号/版本取自描述文字或 CISA ADP 补充、或记录写了硬件版本）。版本比较只在两边格式一致、至少两段数字时进行，否则视为无法判断。
- 结论等级：`Exact` 且在 KEV → 红；`Exact` 且 CVSS ≥ 7（或未提供 CVSS）→ 黄；只匹配型号/无法比较版本时，若该型号有 KEV 漏洞 → 黄（“可能受影响”，不标红），否则 → 绿色提示（列出 CVE，不计为问题）；型号未识别或品牌不在库中 → 灰。
- 不登录时没有固件版本，结论最多为“可能受影响”。路由器登录检测读到固件版本后调用 `fwvuln::evaluate_firmware(brand, model, Some(version))` 得到同一规则编号的精确结论。

## 检测范围边界（只检测自己的网络）

“只检测用户自己的网络”在代码层面由 `scope.rs` 强制执行：

- `Scope` 由本机网卡的**私有**网段建立；本机若不在私有网段（例如直接拿到公网地址），引擎拒绝运行主动扫描。
- 默认网卡像 VPN/隧道（网卡类型 Tunnel/PPP，或名称/描述为 tun*/wg*/utun*/WireGuard/TAP-Windows/AnyConnect 等，见 `netinfo::looks_like_tunnel`）时拒绝体检和修复：全局 VPN 下“本网段”属于 VPN 服务商或公司。
- 网关不在本网段时（点对点链路等），不对它发送任何探测（SSDP 单播、NAT-PMP 也一样）。
- 所有主动探测（端口扫描、服务探测、UPnP 查询等）在发包前都要经过 `Scope::check`；不在本机私有网段内的地址一律拒绝，即使调用方传入了别的地址。
- 唯一的扩展口是 `Scope::allow_extra`，**只接受私有地址**，目前只用于上游光猫探测（`gateway.rs` 中固定的 `192.168.1.1`、`192.168.0.1`、`192.168.100.1`、`192.168.1.254`）。
- 探测只读取公开的握手信息（欢迎横幅、HTTP 标题、TLS 证书、无需认证服务的握手应答），**不尝试任何密码、不读取设备数据、不修改设置**；UPnP 只调用读取类操作，绝不添加或删除端口映射。
- 每台设备有并发连接上限，保护低端 IoT 设备。
- 恶意设备拖慢体检的路径都有总时限：每台设备的服务探测 60 秒（深度 180 秒，超时的端口仍列为开放、不臆造服务）；UPnP 映射表读取 30 秒（没读完会写进证据）；SSDP 描述文件各设备并行读取；mDNS/SSDP 每台设备每类信息最多 16 条。

对外部互联网的访问不属于“扫描”，只限于 README“本软件的联网行为”中列出的固定地址，并全部记入报告中的联网记录（`Context::log_net`）。`--no-internet`（`Options::allow_internet = false`）可关闭 DoH 比对、TLS 站点检测和 HTTP 注入检测。

## 一键修复（`remedy/`）

体检本身只读；“一键修复”是唯一会修改设置的功能，且必须由用户逐项确认：

- **计划**：`remedy::plan(report)` 是纯函数，只根据报告推导修复项（`FixAction`：会改什么、可能的副作用、
  需要的条件、是否已在真机验证、是否支持）。`scan::run` 结束时把**支持的**修复项挂到对应结论的
  `Finding::fix_action` 上（可选字段，旧报告兼容）；不支持的不挂，界面回退到手动教程。
- **本机 DNS**（`local.rs`）：DNS-001 黄（DNS 指向局域网里的非路由器设备）→ 改回自动获取；DNS-002/004
  且本机 DNS 不是路由器 → 改为 223.5.5.5 / 119.29.29.29；若本机 DNS 就是路由器，修复属于路由器（计划里写明）。
  Windows `netsh interface ip set dns name=<网卡> source=dhcp|static …`（先用 `net session` 检测管理员权限；
  备份读注册表 `Tcpip\Parameters\Interfaces\{GUID}\NameServer`）、macOS `networksetup -setdnsservers <服务> Empty|<IP…>`、
  Linux `nmcli connection modify … ; nmcli device reapply …` 或 `resolvectl dns|revert`。全部固定参数、不经 shell，
  网卡/服务/连接名先过 `validate_name`（拒绝引号、控制字符、以 `-` 开头）。
- **路由器**（`router_fix.rs`）：适配器的写方法默认“不支持”，只有参考开源实现里有确切请求格式的操作才能实现；
  目前小米/TP-Link 的参考实现里都没有这些写接口，见 `docs/router-adapters.md`。
- **执行**（`apply.rs`）：只接受计划内、支持、逐项确认过的项；未在真机验证的项需要第二次确认；修改前先做
  网络自检（本来就不通则拒绝修改）；**任何修改之前**先把备份（本机 DNS 设置、路由器配置快照，不含任何口令）
  用与设备清单相同的 ChaCha20-Poly1305 密钥加密保存为 `fixbackup-<编号>.bin`；每项修改后自检
  （网关可达、系统解析器能解析 `www.baidu.com`、允许外网时再做一次固定 HTTPS 握手并记入联网记录），
  失败立即还原该项并停止后续项；最后只复查相关检测（本机 DNS → `dnscheck`；路由器 → 重新读取配置并跑 RT-* 规则）。
- **回滚**：`remedy::rollback(backup_id, creds)` 只在与备份时相同的网关（IP 与 MAC）上执行，逆序还原所有“已修改”的项。
- **口令**：路由器管理密码全程 `Zeroizing`，不写盘、不进日志；修改管理密码时的新密码只在结果中出现一次
  （命令行 `--json-out` 也不会写入），本软件不保存它，因此事后无法自动改回旧密码。
- 引擎也会校验网关在 `Scope` 内（只操作用户自己的网关）。

## 权限模型

- **默认以普通用户权限运行**。设备发现用 TCP 连接触发系统 ARP 解析后读取 ARP 表，端口扫描用 TCP 全连接，都不需要管理员权限，也不需要安装抓包驱动（WinPcap/Npcap 等）。
- **唯一需要特权的检测是恶意 DHCP 服务器探测**（`lanmitm.rs::check_dhcp`）：它要绑定 UDP 68 端口发送 DHCPDISCOVER 并收集所有 OFFER。普通权限下绑定失败，该项如实标为“未检测”，不影响其余检测。
- **不监听任何网络端口**：所有套接字都是主动发起的客户端连接，或绑定在临时端口上用于接收自己查询的应答（mDNS/SSDP/DNS/NAT-PMP）；DHCP 探测在需要时临时绑定 UDP 68，结束即关闭。没有任何服务端监听。
- 读取系统信息时调用的外部程序：`arp`、`nmcli`（Linux）、`system_profiler`（macOS），均以固定参数调用，不经过 shell。
  Windows 一律用 `%SystemRoot%\System32\<程序>.exe` 的绝对路径、macOS 用 `/usr/sbin/…`（`util::system_program`）：
  Windows 按名字启动程序时会先查找本程序所在目录，放在“下载”文件夹里以管理员身份运行时，旁边被放置的同名 exe 会被提权执行。
- 一键修复修改本机 DNS 需要管理员权限（`netsh`/`networksetup`/`nmcli`/`resolvectl`）；没有权限时如实提示“需要管理员权限”，不做任何修改。
- `unsafe` 代码：引擎 `#![deny(unsafe_code)]`，命令行 `#![forbid(unsafe_code)]`；唯一例外是 `wifi.rs` 中调用 Windows Native WiFi API 的 FFI 部分（局部 `#[allow(unsafe_code)]`）。

## 本地存储

`store.rs`：

- 位置：系统的本地应用数据目录下的 `HomeNetGuard/`（可用 `--data-dir` 指定）；
- 内容：每个网络（以网关 MAC 区分）的已知设备清单、上次的网关 MAC、体检次数——用于陌生设备提醒和 ARP 变化检测；
- 加密：ChaCha20-Poly1305，密钥存于同目录的独立文件 `state.key`，仅当前用户可读（Unix 0600，已存在的文件也会收紧；Windows 依赖用户目录默认 ACL）；后续计划迁移到系统密钥库（Windows DPAPI / macOS 钥匙串）；
- 文件格式 `HNG2`：魔数 + 12 字节随机 nonce + 密文，数据块名称（`state`、`fixbackup-<编号>`）作为 AEAD 附加认证数据，互换/改名的文件解密失败；旧格式 `HNG1`（无附加数据）只读兼容；
- 清除：`hng wipe` 先删除密钥文件（删不掉就报错，不会谎称“已删除”），再删除数据与残留的临时文件，历史数据立即不可恢复；
- WiFi 密码只在内存中评估强度，使用 `Zeroizing` 在用后清零，从不写入磁盘。

## 不受信任的输入

局域网内的设备可能是恶意的（例如被入侵的摄像头），因此：

- 所有来自设备的数据（横幅、HTTP 响应、UPnP 描述、mDNS 记录等）都限制读取大小和超时，按不可信数据处理；
- HTML 报告中的设备内容全部经过 HTML 转义，报告带 `default-src 'none'` 的 CSP，不执行任何脚本；
- TLS 校验同时使用内置 Mozilla 根证书（webpki-roots）和系统根证书，以区分“网络伪造证书”和“本机被装额外根证书”。

## 构建与发布

- CI（`.github/workflows/ci.yml`）：Windows/macOS/Linux 上运行 `cargo fmt --check`、`cargo clippy -D warnings`、`cargo test`；`cargo audit` 与 `cargo deny check`；桌面端存在时额外检查。
- 发布（`.github/workflows/release.yml`）：`v*` 标签触发，构建四个平台的命令行版与 Windows（NSIS + MSI）/ macOS（DMG）桌面安装包，生成 `SHA256SUMS` 与 GitHub 构建来源证明，创建草稿 Release。目前没有代码签名证书，安装包未签名。
