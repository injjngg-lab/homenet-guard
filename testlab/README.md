# HomeNet Guard 自动化测试实验室（testlab）

用 Linux 网络命名空间 + veth + 网桥搭一个**模拟的家庭局域网**，在其中的“电脑”上运行**真实的 `hng` 二进制**，
再用脚本检查 JSON 报告里的结论是否符合预期。不依赖外网，也不碰宿主机自己的网络。

```bash
sudo testlab/run.sh            # = all：先 dirty，再 clean（含“新设备”复测）
sudo testlab/run.sh dirty
sudo testlab/run.sh clean
```

扩展场景（ARP 欺骗、双层 NAT、运营商级 NAT、危险服务、恶意设备、安全边界）在 `run_more.sh` 里，
复用 `run.sh` 的工具函数（`run.sh` 被 `source` 时只定义函数、不执行）：

```bash
sudo testlab/run_more.sh            # = all：arpspoof arpchange doublenat cgnat services hostile scope
sudo testlab/run_more.sh hostile    # 单独跑一个场景
```

- 需要 root（创建命名空间、绑定 UDP 68 做 DHCP 探测、iptables）。依赖：iproute2、iptables、python3（仅标准库）；
  有 `dnsmasq` 时路由器的 DHCP 用真实 dnsmasq，没有时退回 Python 模拟（也可 `GW_DHCP=python` 强制）。
- `hng` 默认取 `target/debug/hng`，不存在时自动 `cargo build`；可用 `HNG=/path/to/hng` 指定。
- 每次体检约 15–30 秒。报告（JSON/HTML/文本）、体检进度和各模拟设备的日志保存在 `testlab/out/<场景>/`。
- 无论成功、失败还是被 Ctrl-C/SIGTERM 中断，`trap` 都会清理全部命名空间、网桥和进程；
  脚本开始时也会先清理上次残留，可重复运行。所有命名空间都以 `hngl-` 开头。

## 为什么必须在命名空间里测

引擎的安全边界（`scope.rs`）只允许扫描本机所在的**私有**网段且不大于 /22。实验室把“电脑”放进
192.168.50.0/24 的命名空间里，引擎看到的就是一个普通的家庭网络；安全边界本身没有做任何放宽。

## 拓扑

```
                 hngl-sw（交换机命名空间，网桥 br0，关闭组播侦听）
   ┌──────────┬──────────┬──────────┬──────────┬──────────┬──────────┐
 hngl-gw    hngl-pc    hngl-cam   hngl-tv    hngl-iot   hngl-rogue  (hngl-new)
 .1 路由器   .10 电脑    .20 摄像头  .30 电视盒子 .40 IoT     .66 冒充者   .77 新设备
 TP-Link    Intel      海康威视    创维        乐鑫       本地管理MAC   乐鑫
```

- MAC 地址使用真实厂商 OUI（取自 `crates/hng-engine/data/oui.tsv.gz`），以检验按厂商识别设备类型。
- 电脑的默认路由指向 .1，`/etc/netns/hngl-pc/resolv.conf` 把 DNS 设为 192.168.50.1（`ip netns exec` 会自动挂载）。
- 模拟服务都在 `sim/services.py`（Python 3 标准库），按角色运行在各自的命名空间里。

## dirty 场景：被入侵、配置糟糕的家

| 模拟的威胁 | 怎么模拟 | 预期结论 |
|---|---|---|
| 路由器 DNS“纠错”劫持 | 路由器 DNS 把任何查不到的名字都解析到广告服务器 61.160.200.88 | `DNS-002` 黄 |
| 路由器透明拦截 DNS | 路由器 iptables `PREROUTING -p udp --dport 53 -j DNAT --to 192.168.50.1:53`，发往任意地址（如保留地址 198.51.100.53）的查询都被代答 | `DNS-003` 黄 |
| 冒充路由器的 DHCP 服务器 | .66 上的第二个 DHCP 服务器回 OFFER，把网关和 DNS 指向自己 | `DHCP-001` 红（证据中列出 .66） |
| UPnP 把摄像头开到公网 | 路由器 UPnP IGD：SSDP 应答（单播回 M-SEARCH 的源端口）、描述文件（TP-LINK TL-WDR5620）、`GetExternalIPAddress` 返回公网地址 58.20.1.2、`GetGenericPortMappingEntry` 返回 2 条映射（外网 8554 → 摄像头 554，51413/UDP → IoT），第 3 条返回 SOAP 错误 713 | `UPNP-001` 红，`NAT-001` 绿（有公网 IP） |
| 路由器开着 telnet | 23 端口 IAC 协商 + `TL-WDR5620 login:` | `EXP-TELNET` 黄 |
| 摄像头被植入后门 shell | 摄像头 23 端口连上即输出 `BusyBox v1.22.1 built-in shell (ash)` 和 `# ` | `EXP-SHELL` 红（不重复报 `EXP-TELNET`） |
| 摄像头视频流无密码 | RTSP 554 对 DESCRIBE 返回 200 + 含 `m=video` 的 SDP | `EXP-RTSP` 黄 |
| 电视盒子开着 ADB | 5555 端口收到 CNXN 直接回 CNXN（未开启认证的 adbd） | `EXP-ADB` 红 |
| IoT 设备 MQTT/Redis 无认证 | MQTT 1883 回 CONNACK rc=0；Redis 6379 回 `+PONG` | `EXP-UNAUTH` 黄 ×2 |

同时检查：发现 6 台设备；.1 识别为路由器（型号来自 UPnP 描述）、.20 摄像头（海康 OUI + 554）、
.30 电视（mDNS 应答 `_googlecast._tcp` 的 PTR/SRV/TXT `md=MiBOX4`/A，按 RFC 6762 §6.7 单播回查询源端口）、
.40 智能家居（乐鑫 OUI）；网关 MAC、DNS 服务器、外网地址正确；`--no-internet` 时 DNS-004/TLS/HTTP 注入项必须是“未检测”（灰）。

## clean 场景：同样的拓扑，配置正确

- 路由器 DNS 对不存在的名字如实返回 NXDOMAIN，没有 DNAT 拦截 → `DNS-002`、`DNS-003` 绿；
- 没有冒充者 → `DHCP-001` 绿，且只列出路由器一个 DHCP 服务器；
- 摄像头 RTSP 返回 401（Digest 认证），telnet 显示 `login:` → 端口标记 `auth_required`，只有 `EXP-TELNET` 黄；
- 电视盒子不开 ADB；IoT 的 MQTT 返回 rc=5、Redis 返回 `-NOAUTH`；
- UPnP 仍开着但映射表为空 → `UPNP-001` 黄（“路由器开启了 UPnP”）；
- 预期：**没有任何红色**，也没有 `DNS-002/DNS-003/DHCP/EXP-SHELL/EXP-ADB/EXP-RTSP/EXP-UNAUTH` 的黄色。

### 新设备提醒（DEV-NEW）

clean 场景第一次体检后（报告应提示“第一次在这个网络体检，已记住这些设备”，且没有 `DEV-NEW`），
加入一台新设备 .77（乐鑫 OUI，开 80 端口），用**同一个 `--data-dir`** 再体检一次：
预期 `DEV-NEW` 黄，证据只列出 .77，其他设备不能被标记为新设备，仍然没有红色。

## 扩展场景（run_more.sh）

模拟设备在 `sim/more_services.py`（复用 `sim/services.py` 的基础实现），断言在 `assert_more.py`。
新增主机：.66 攻击者（Realtek OUI）、.50 家用服务器（Synology OUI）、.41 可疑 IoT（乐鑫 OUI）、
.60 未知设备（不在 OUI 表中的 A0:B1:C2）、.99 恶意设备（腾达 OUI）、上游光猫 192.168.1.1（华为 OUI）。

| 场景 | 怎么模拟 | 预期结论 |
|---|---|---|
| `arpspoof` ARP 欺骗 | .66 用 AF_PACKET 原始套接字每 0.3 秒向电脑单播“192.168.50.1 is-at 攻击者 MAC”，并抢答电脑对网关的 ARP 询问；攻击者开转发（关 ICMP 重定向），电脑照常上网 | `ARP-001` 黄：.1 和 .66 同一个 MAC，证据“网关 192.168.50.1 的 MAC：00:e0:4c:66:00:66”；报告的网关 MAC 就是攻击者的；网关的 telnet 仍能经攻击者扫到（`EXP-TELNET` 黄） |
| `arpchange` 网关 MAC 变化 | 同一个 `--data-dir` 体检两次；两次之间把路由器 eth0 的 MAC 从 TP-Link 换成华为 OUI，清空电脑邻居表 | 第一次 `ARP-001` 绿；第二次 `ARP-002` 黄（新旧 MAC 都在说明和证据里），设备清单沿用上次（不是“第一次体检”），`DEV-NEW` 只列出换了 MAC 的网关 |
| `doublenat` 双层 NAT + 上游光猫 | 路由器 WAN 口 192.168.1.2 用 veth 直连光猫命名空间 192.168.1.1（另一个网段），iptables `MASQUERADE`；光猫 HTTP 标题 `HUAWEI EchoLife HG8546M`、telnet `HG8546M login:`、7547 返回 401 Digest；路由器 UPnP 报告外网地址 192.168.1.2 | 设备 192.168.1.1：`sources=["upstream"]`、`kind=ont`、置信度 85；`EXP-TELNET` 黄 @192.168.1.1；`GW-ID` 证据“上游设备 192.168.1.1……品牌：华为”“上游设备 192.168.1.1 开放了 TR-069 端口 7547”；`NAT-001` 绿“没有独立的公网 IPv4 地址（双层 NAT）” |
| `cgnat` 运营商级 NAT + NAT-PMP | UPnP `GetExternalIPAddress` 返回 100.72.3.4，映射表同 dirty（8554→摄像头 554、51413/UDP→IoT）；路由器 UDP 5351 回答 NAT-PMP 外网地址请求 | `NAT-001` 绿“……（运营商级 NAT）”，`network.cgnat=true`；`UPNP-001` **黄**（不是红），标题不说“在公网上”，证据含映射与“NAT-PMP 已开启，外网地址 100.72.3.4” |
| `services` 危险服务 | .50：FTP `220 (vsFTPd 3.0.3)`、Docker API 2375（`GET /version` 返回含 `ApiVersion` 的 JSON）、memcached 11211（`version`→`VERSION 1.6.21`）；.41：4444 静默监听、37215；.60：VNC `RFB 003.008` | `EXP-FTP` 黄、`EXP-DOCKER` 红、`EXP-UNAUTH`（memcached）黄 @.50；`EXP-KNOWN`（37215，CVE-2017-17215）黄、`EXP-SUSP`（4444）黄 @.41；`EXP-VNC` 黄 @.60（识别为 unknown） |
| `hostile` 恶意设备 | .99：80 端口无 Content-Length 的 200MB 网页（标题和 Server 头是 `<script>alert(1)</script>`）；8080 chunk 长度 `ffffffffffffffff`；8081 永不结束的响应头；8088 标题前有 `İ`/`Ⱥ`（小写后字节变长）；23 端口无尽 telnet 流（IAC 轰炸 + 随机字节 + 未结束的子协商）；4444 二进制垃圾；SSDP 应答里 LOCATION 依次是 `http://8.8.8.8/x.xml`、`file:///etc/passwd`、网关地址、域名、`gopher://`，最后才是自己的 49152 端口（描述文件 300KB，friendlyName 是转义的脚本，controlURL 指向 8.8.8.8 和 file://）；畸形 mDNS（随机字节、声称 65535 条应答、自指压缩指针、越界标签/rdlength/TXT）；畸形 NetBIOS；畸形 DHCP OFFER（选项截断/越界）。路由器不开 UPnP，保证恶意 IGD 一定被尝试 | 体检正常完成且 ≤90 秒；电脑命名空间 iptables 计数“发往 8.8.8.8”为 0、“发往非 192.168/16 的 TCP SYN”为 0，tcpdump 也没有抓到 8.8.8.8 的报文；报告里没有网段外设备；`UPNP-001` 绿（伪造 IGD 被拒）、`DHCP-001` 绿（畸形 OFFER 不算服务器）；中文标题正确取出；JSON 里确实有原始脚本，而 HTML 报告里只有 `&lt;script&gt;alert(1)&lt;/script&gt;`、没有任何未转义的 `<script` |
| `scope` 安全边界 | 两个独立命名空间：1.2.3.10/24（公网网段）和 10.20.0.10/16（过大的私有网段），各有默认路由 | `hng` 非 0 退出，中文错误“网段 1.2.3.10/24 不是私有地址段，已拒绝扫描”/“网段 10.20.0.10/16 过大（超过 /22），不像家庭网络，已拒绝扫描”；该命名空间 iptables 计数 TCP SYN = 0、UDP = 0；没有生成报告 |

### 已知的误报：无线中继器 / 代理 ARP

`ARP-001` 的判据是“有别的 IP 和网关是同一个 MAC”。如果电脑连在一个工作在 MAC-NAT/代理 ARP 模式的
无线中继器（扩展器）上，中继器会用自己的 MAC 代答所有地址（包括网关），电脑看到的网关和其他设备都是
同一个 MAC，也会触发 `ARP-001` 黄。引擎在“风险”里已提示这种情况；实验室没有模拟它（结论与 `arpspoof`
场景完全相同，区分二者需要用户确认是否使用了中继器）。

## 登录检测实验室（run_router.sh，独立）

验证路由器/光猫“登录检测”的端到端流程（与 run.sh 相互独立）：

```bash
sudo testlab/run_router.sh            # = all：xiaomi/tplink/zte/huawei/fiberhome
sudo testlab/run_router.sh xiaomi
```

它搭一个最小的两节点网（192.168.60.0/24），网关上运行 `sim/router_mocks.py`（**精确复现**
各适配器所依据的公开开源登录协议），电脑上用真实 hng 带 `--try-default-router-password` 登录，
断言 GW-LOGIN 与 RT-* 结论：小米/TP-Link 登录成功读到配置（RT-PW 黄、RT-DNS 黄）、中兴登录成功
但配置读取未适配、华为/烽火仅指纹（GW-LOGIN 灰）。详见 `docs/router-adapters.md`。

## 模拟攻击实验室（run_attack.sh）

复用 `run.sh`/`run_more.sh` 的拓扑与函数，模拟设备在 `sim/attack_services.py`，断言在 `assert_attack.py`。
hng 运行时 PATH 最前面是 `sim/attackbin/`：假的 `nmcli`（返回恶意 SSID、记录每次调用）和记录调用的 `sh`/`bash`；
工作目录是场景输出目录，用来检查命令注入的落地文件。

```bash
sudo testlab/run_attack.sh            # = all
sudo testlab/run_attack.sh tarpit     # 单独跑一个场景
```

| 场景 | 怎么模拟 | 预期 |
|---|---|---|
| `redirect` | .70：80 端口 302 到 `http://8.8.8.8/`、8080 端口 301 到网关的 18999；SSDP LOCATION 指向网关 18998 / 8.8.8.8 / 自己（但描述文件 302 到 8.8.8.8）/ 自己（但 URLBase 指向网关 18997） | 网关 18997–18999 收到的 SYN 为 0；电脑发往 8.8.8.8 的报文为 0；80 端口的“跳转”只记录在 detail 里；`UPNP-001` 绿 |
| `tarpit` | .80：iptables 把所有 TCP 端口转到一个每 2 秒吐 1 字节、永不结束的服务；路由器 UPnP 映射表每条拖 3.5 秒、无穷多条，第一条把摄像头 554 开到公网 | 体检 ≤200 秒完成（实测约 105 秒）；tarpit 的端口如实列为开放；`UPNP-001` 红，证据含 8554→.20:554 和“设备回应太慢，30 秒内只读到前 N 条” |
| `names` | .90：mDNS 主机名/实例/TXT、NetBIOS 名、HTTP 标题与 Server、telnet 欢迎信息、UPnP friendlyName 里都带 `<img onerror>`/`<svg onload>`/`$(touch …)`/反引号/分号/ESC 控制序列；假 nmcli 的 SSID 同样恶意；路由器开 telnet、未认证 ADB、无密码 Redis | JSON 里有原始字符串、HTML 里只有转义后的；JSON/HTML/命令行输出里没有 ESC/BEL；没有落地文件、没有调用 shell、SSID 从不作为命令参数；`EXP-TELNET` 黄、`EXP-ADB` 红、`EXP-UNAUTH` 黄 @.1；抓包：`--no-internet` 下发往本网段以外的只有 README 写明的上游光猫探测（4 个地址的 80 端口）与 198.51.100.53:53 |
| `dhcp` | 4a：路由器不回应 DHCP，只有 .66 回应（网关填真路由器、DNS 指向自己）；4b：.66 在选项 54 里冒用路由器地址 | 4a：`DHCP-002` 黄，说明中指出 .66；4b：`DHCP-001` 红，证据中有真实来源 .66 |
| `dnshijack` | 允许联网；路由器 DNS 把所有正常域名解析到 .66；网关对转发流量立即 RST/ICMP 拒绝 | `DNS-004` 红（解析到保留/内网地址）；TLS/HTTP 检测什么都没测到时不是绿色；抓包里每个本网段以外的目的地（DoH 三个服务器、198.51.100.53）都出现在报告的联网记录里 |
| `arpgratuitous` | .66 向全网广播“网关 IP 在我这里”的免费 ARP | `ARP-001` 黄，报告的网关 MAC 是攻击者的 |
| `gwout` | 电脑的默认网关 10.99.0.1 在同一链路上，但不在 192.168.50.0/24 里 | 电脑发往 10.99.0.1 的报文为 0（不做 SSDP 单播/NAT-PMP/扫描）；报告如实写出网关地址（路由器两个 IP 同一个 MAC，所以会有 `ARP-001` 黄，属于这个拓扑的预期） |
| `vpn` | 只有 tun0（10.8.0.2/24），默认路由走 tun0 | hng 非 0 退出，中文错误“当前默认网络是 VPN/隧道（tun0）……”；tun0 上没有任何报文；没有报告 |
| `ipv6ra` | .66 每 2 秒发恶意 IPv6 RA（2001:db8:bad::/64） | 体检正常完成；**已知缺口**：引擎没有恶意 RA 检测（打印 GAP）。内核没有 IPv6 时记为 SKIP |

## 文件

- `run.sh`：搭建网络、启动模拟服务、运行 hng、断言、清理。
- `run_more.sh`：扩展场景（source `run.sh` 复用其函数和清理逻辑）。
- `sim/more_services.py`：扩展场景的模拟设备（可配置的路由器 + NAT-PMP、ARP 欺骗者、上游光猫、FTP/Docker/memcached、可疑 IoT、VNC、恶意设备）。
- `assert_more.py`：扩展场景的断言（复用 `assert_report.py` 的工具函数）。
- `sim/services.py`：各角色的模拟服务（DNS、DHCP、SSDP/UPnP IGD、HTTP、telnet、RTSP、ADB、mDNS、MQTT、Redis）。
- `sim/router_mocks.py`：各品牌路由器/光猫登录协议的模拟服务（登录检测实验室用）。
- `run_router.sh`：登录检测端到端实验室（见上）。
- `run_attack.sh`、`sim/attack_services.py`、`sim/attackbin/`、`assert_attack.py`：模拟攻击实验室（见上）。
- `assert_report.py`：读取 JSON 报告，打印结论表并逐项断言（rule_id + 严重程度 + 目标设备、设备数量与类型等）。

## 没有模拟的部分

- WiFi（加密方式、WPS）：命名空间里没有无线网卡，引擎如实标为“未检测”。
- 需要外网的检测（DNS-004 真实域名比对、TLS 劫持、HTTP 注入）：实验室用 `--no-internet` 运行，只检查它们被标为“未检测”。
- IPv6 暴露（公网 IPv6 前缀、IPv6 防火墙）：命名空间里没有公网 IPv6，`IPV6-001` 只能是“本机未使用公网 IPv6”。
- 无线中继器造成的 `ARP-001` 误报（见上）、间歇性 ARP 欺骗（一次体检只看当时的邻居表）。
- 路由器/光猫登录检测（`GW-LOGIN`）与固件漏洞库（`GW-CVE`）：不在本实验室范围内。

## 一键修复实验室（`run_fix.sh`）

```bash
sudo testlab/run_fix.sh            # = all：local trusted failure refuse router
sudo testlab/run_fix.sh failure    # 单独跑故障注入
```

192.168.61.0/24：`hngf-gw`（.1，小米登录协议 mock + 正常 DNS，lo 上挂 223.5.5.5/119.29.29.29 充当“可信公共 DNS”）、
`hngf-dns`（.53，冒充 DNS：任何名字都解析到自己）、`hngf-pc`（.10，DNS 指向 .53 → DNS-001/DNS-002 黄）。
本机 DNS 的修改通过 `sim/fakebin/resolvectl`（PATH 优先）完成——它只改写测试命名空间自己的
`/etc/resolv.conf`，并拒绝在其他命名空间运行；`sim/fakebin/nmcli` 模拟“没有 NetworkManager”，
防止命名空间里的 hng 通过 D-Bus 碰到宿主机的 NetworkManager。hng 本身走真实的 Linux/resolvectl 代码路径。

| 场景 | 断言 |
|---|---|
| local | 改回自动获取：resolv.conf 变为 .1；结果 applied；复查 DNS-001/DNS-002 由黄变绿；`--rollback` 恢复为 .53；备份文件加密 |
| trusted | 改为 223.5.5.5/119.29.29.29：配置改变、DNS-002 变绿；回滚恢复 |
| failure | 故障注入：网关 DNS 重启为“不服务可信 DNS”→ 修改后自检失败 → 该项 rolled_back、stopped、配置自动还原，命令序列为“修改 → 还原” |
| refuse | 不确认该项 / 不确认“尚未真机验证” / 计划外的项 → 拒绝，未调用任何修改命令 |
| router | `router-dns` 在 `--list` 中标为不支持（参考实现没有写接口）、执行被拒绝、mock 审计日志中没有任何写请求 |

Windows/macOS 的本机 DNS 修改无法在这里实测：`remedy/local.rs` 的单元测试覆盖了命令构造与输出解析。
