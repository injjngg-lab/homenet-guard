# HomeNet Guard 自动化测试实验室（testlab）

用 Linux 网络命名空间 + veth + 网桥搭一个**模拟的家庭局域网**，在其中的“电脑”上运行**真实的 `hng` 二进制**，
再用脚本检查 JSON 报告里的结论是否符合预期。不依赖外网，也不碰宿主机自己的网络。

```bash
sudo testlab/run.sh            # = all：先 dirty，再 clean（含“新设备”复测）
sudo testlab/run.sh dirty
sudo testlab/run.sh clean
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

## 文件

- `run.sh`：搭建网络、启动模拟服务、运行 hng、断言、清理。
- `sim/services.py`：各角色的模拟服务（DNS、DHCP、SSDP/UPnP IGD、HTTP、telnet、RTSP、ADB、mDNS、MQTT、Redis）。
- `sim/router_mocks.py`：各品牌路由器/光猫登录协议的模拟服务（登录检测实验室用）。
- `run_router.sh`：登录检测端到端实验室（见上）。
- `assert_report.py`：读取 JSON 报告，打印结论表并逐项断言（rule_id + 严重程度 + 目标设备、设备数量与类型等）。

## 没有模拟的部分

- WiFi（加密方式、WPS）：命名空间里没有无线网卡，引擎如实标为“未检测”。
- 需要外网的检测（DNS-004 真实域名比对、TLS 劫持、HTTP 注入）：实验室用 `--no-internet` 运行，只检查它们被标为“未检测”。
- ARP 欺骗、上游光猫（双层 NAT）、NAT-PMP、IPv6 暴露：本实验室暂未覆盖。
