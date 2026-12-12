# 路由器/光猫登录检测适配器

本文记录“登录检测”（模块 2b，`crates/hng-engine/src/router/`）各品牌适配器的协议来源、
实现范围，以及未适配项。**所有协议都基于真实、公开、可工作的开源实现**，每个适配器源文件
顶部都标注了出处（仓库 URL + 文件 + commit/版本）。

## 原则

- **只读**：登录检测只读取配置，绝不修改任何设置、绝不重启。唯一的写路径是用户逐项确认的
  “一键修复”（见下文），且只用参考实现里确有的接口——目前路由器侧没有任何可用的写接口。
- **只测自己的网络**：只对本机默认网关或其上游光猫发起登录（均经 `Scope::check`）。
- **口令安全**：管理口令全程用 `zeroize::Zeroizing` 持有，绝不写盘、绝不进日志、绝不出现在
  报告/证据里（报告只写账号名）。
- **诚实**：找不到可信公开实现的品牌只做指纹识别，返回“该型号登录检测尚未适配”，绝不臆造协议。
  所有首批适配器 `verified_on_real_device = false`，结论会追加“适配器依据公开开源实现编写，
  尚未在真机上验证”。

## 适配器一览

| 品牌 | 适配器 | 登录 | 配置读取 | 协议来源 |
|---|---|---|---|---|
| 小米 MiWiFi | `xiaomi.rs` | ✅ 已实现 | 型号/固件、WAN DNS、WiFi 加密 | pymiwifi + hass-miwifi |
| TP-Link | `tplink.rs` | ✅ 已实现（经典 stok） | 型号/固件、WAN DNS | tplinkrouterc6u |
| 中兴 ZTE 光猫 | `zte.rs` | ✅ 已实现（验证登录） | 暂未适配（见下） | zte-f6600p-exporter |
| 华为 EchoLife 光猫 | `huawei.rs` | ❌ 仅指纹 | — | 未找到可信的网页登录公开实现 |
| 烽火 Fiberhome 光猫 | `fiberhome.rs` | ❌ 仅指纹 | — | 登录流程公开、但口令哈希算法未公开 |

## 各品牌细节

### 小米 MiWiFi（`xiaomi.rs`）
- 来源：
  - scientifichackers/pymiwifi `pymiwifi/api.py`（PyPI v0.0.2）
  - dmamontov/hass-miwifi `custom_components/miwifi/luci.py`（commit 8442d60）
- 登录：`POST /cgi-bin/luci/api/xqsystem/login`，`password = sha1(nonce + sha1(pwd + KEY))`，
  公钥常量 `a2ffa5c9be07488bbb04a3a47d3c5f6a`；返回 JSON 含 `token`。
- 读取：`GET /cgi-bin/luci/;stok=<token>/api/misystem/newstatus`（hardware/romversion）、
  `/api/xqnetwork/wan_info`（info.dns1/dns2）、`/api/xqnetwork/wifi_detail_all`（info[].encryption）。
  字段名取自 hass-miwifi 的解析代码。
- 未适配：端口转发/DMZ/UPnP/TR-069/远程管理（这些在 MiWiFi 的其他端点，参考实现未覆盖）→ 保持 `None`。

### TP-Link（`tplink.rs`）
- 来源：tplinkrouterc6u `tplinkrouterc6u/client/xdr.py`、`client/r.py`（PyPI v5.45.0）。
- 登录（经典 tplogin.cn JSON/stok）：`POST /`，body `{"method":"do","login":{"password":<securityEncode(pwd)>}}`；
  返回 JSON 含 `stok`。`securityEncode` 两个字典常量见 `crypto.rs`。
- 读取：`POST /stok=<stok>/ds`：`device_info.info`（device_model/sw_version）、
  `network.wan_status.pri_dns/snd_dns`（WAN DNS）。
- 未适配：较新 Archer 机型的 **RSA+AES+签名加密登录**（xdr 的子类 c6u.py）。该方案需引入
  RSA/AES 等大量密码学依赖，出于“最小攻击面”的产品原则本批次未实现；指纹仍可识别，
  加密登录机型会返回“登录失败”并在结论中说明。

### 中兴 ZTE ZXHN 光猫（`zte.rs`）
- 来源：vevsvevs/zte-f6600p-exporter `zte_f6600p_export.py`（commit 450d624，`Router.login`）。
- 登录（sha256 挑战）：`GET /?_type=loginData&_tag=login_entry`（取 `sess_token`）→
  `GET /?_type=loginData&_tag=login_token`（XML，拼文本为 nonce）→
  `POST /?_type=loginData&_tag=login_entry`，`Password = sha256(pwd + nonce)`；返回 `login_need_refresh` 为真即成功。
- 已实现：**识别 + 登录验证**（可验证管理密码是否可用、默认口令是否可登录）。
- 未适配：登录后读取 DNS/端口转发等具体配置。参考实现读取整机配置依赖**加密的整机备份导出**
  （RSA 包裹 AES-CCM + Type-6 解密），复杂度高，本批次未适配；`read_config` 返回空配置，
  GW-LOGIN 结论如实说明“已登录、配置读取尚未适配”。

### 华为 EchoLife HG8xxx 光猫（`huawei.rs`，仅指纹）
- 在公开开源实现中**没有找到可信的 HG8xxx 网页管理界面登录协议实现**：搜到的多为 telnet/串口
  或固件漏洞脚本（例如 sirjeannot/huawei-ont-2-mqtt 走 telnet，与网页登录无关）。
- 按“不臆造协议”的原则，只识别品牌/型号，登录返回“尚未适配”。

### 烽火 Fiberhome HG6xxx/AN55xx 光猫（`fiberhome.rs`，仅指纹）
- 来源：prasarjand/fiberhome-ont-exporter `fiberhome_exporter.py`（commit fa72965）。
- 该实现给出了登录**流程**（`GET /cgi-bin/ajax?ajaxmethod=get_refresh_sessionid` → `sessionid`；
  `POST /cgi-bin/ajax` do_login，字段 `loginpd=<口令哈希>` → `session_valid`），但**只硬编码了一个
  已算好的口令哈希**，明文口令→哈希的算法在设备网页 JS 里、该实现未给出。
- 因此无法由用户输入的明文口令正确生成 `loginpd`，按“不臆造协议”的原则只做指纹识别。

## 一键修复（写操作）支持情况

一键修复（`crates/hng-engine/src/remedy/`）给 `Adapter` 增加了一组**可选**写方法
（`set_upnp`、`set_wps`、`set_wan_dns`、`delete_port_forward`/`add_port_forward`、`set_dmz`、
`set_remote_mgmt`、`change_admin_password`，以及 `supports_write(op)`），**默认全部返回“不支持”**。
规则：只有当适配器所依据的同一份开源实现里能找到确切的请求格式时，才可以覆盖对应方法；
否则该修复项在计划中标为 `supported = false`、附上原因，界面不显示「一键修复」按钮，回退到手动教程。

逐一核对参考实现（2026-12-12，下载到全新临时目录、只读阅读、未执行其中任何代码）：

| 修复项 \ 品牌 | 小米 MiWiFi | TP-Link（经典 stok） | 中兴/华为/烽火 |
|---|---|---|---|
| 关闭 UPnP（`RouterDisableUpnp`） | 不支持 | 不支持 | 不支持 |
| 关闭 WPS（`RouterDisableWps`） | 不支持 | 不支持 | 不支持 |
| 修改 WAN DNS（`RouterSetDns`） | 不支持 | 不支持 | 不支持 |
| 删除端口转发（`RouterDeletePortForward`） | 不支持 | 不支持 | 不支持 |
| 关闭 DMZ（`RouterDisableDmz`） | 不支持 | 不支持 | 不支持 |
| 关闭远程管理（`RouterDisableRemoteMgmt`） | 不支持 | 不支持 | 不支持 |
| 修改管理密码（`RouterChangeAdminPassword`） | 不支持 | 不支持 | 不支持 |

依据：

- **小米**：dmamontov/hass-miwifi `custom_components/miwifi/luci.py`（commit 8442d60；main 分支复核相同）
  的写接口只有 `xqnetwork/set_wifi`、`xqnetwork/set_wifi_without_restart`、`xqsystem/reboot`、
  `misystem/led`、`xqsystem/upgrade_rom`；scientifichackers/pymiwifi `pymiwifi/api.py`（PyPI v0.0.2）只有读取接口。
- **TP-Link**：tplinkrouterc6u（PyPI v5.45.0）经典 stok 客户端 `client/xdr.py`、`client/r.py` 的写操作只有
  `set_wifi`（`wireless.wlan_host_2g/5g.enable`、`guest_network.guest_2g.enable`）、`system.reboot`、
  `network.change_wan_status`（PPPoE）。端口转发的增删（`add/update/delete_ipv4_port_forward`）只在
  `client/c6u.py`，走 `admin/nat?form=vs` + RSA/AES 加密协议，本适配器没有实现该登录，不能套用到经典 stok 协议上。
- **中兴**：zte-f6600p-exporter 只有登录与整机配置导出；**华为/烽火**：只有指纹识别。

因此目前路由器侧的修复项**全部回退到手动教程**；修复流程本身（登录 → 读取配置作为备份 → 修改 →
网络自检 → 失败立即还原 → 重新读取配置复查）已在 `remedy/router_fix.rs` 与 `remedy/apply.rs` 实现，
并用模拟后端做了单元测试（含故障注入）。将来为某个品牌加写操作时：在适配器里覆盖对应方法并在
`supports_write` 声明，在源文件头注释与本表写明出处（仓库 + 文件 + commit），在
`testlab/sim/router_mocks.py` 里按参考实现复现该端点（保留状态，重新读取能看到变化），并在
`testlab/run_fix.sh` 加端到端用例。所有写操作 `verified_on_real_device = false`，界面/命令行会要求第二次确认
“此型号的自动修复尚未在真机验证，可能导致断网；已自动备份，可回滚”。

`router_mocks.py --audit FILE` 会识别上述参考实现中**确实存在**的写接口（以及任何未知 POST），记录并拒绝；
`run_fix.sh router` 断言 hng 不会发出任何写请求。

## 默认口令字典（`defaults.rs`）

仅在用户显式勾选“尝试出厂默认口令”时使用。每品牌最多 5 组常见 admin 默认口令，默认口令之间
间隔 ≥2 秒、成功即停、立即退出登录；光猫“超级管理员”公开默认口令每组只尝试 1 次。

光猫超级管理员公开默认口令（来源见 `defaults.rs` 头注释，均可在多处公开查到）：
电信 `telecomadmin`、移动 `CMCCAdmin`、联通 `CUAdmin`。**注意**：这些口令由各省管理中心下发，
许多地区在光猫注册到 OLT 后会被改为随机值，因此“尝试失败”并不代表安全。报告中只写账号名，
绝不写口令明文。

## 测试

- 单元测试：`crypto.rs`（小米/TP-Link/中兴口令算法的已知向量）、`rules.rs`（各 RT-* 规则）、
  各适配器指纹匹配。
- 端到端：`testlab/sim/router_mocks.py` 精确复现各适配器协议，`testlab/run_router.sh` 在命名空间里
  用真实 hng 带凭据登录各 mock，断言 GW-LOGIN 与 RT-* 结论：
  `sudo testlab/run_router.sh all`。
