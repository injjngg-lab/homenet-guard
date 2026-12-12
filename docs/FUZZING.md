# 模糊测试（Fuzzing）

引擎要解析大量来自局域网设备和操作系统的不可信数据。原则：**恶意路由器/IoT 设备不能让
体检崩溃、卡死、耗尽内存，也不能误导结论**。`fuzz/` 下用 [cargo-fuzz]（libFuzzer）对每个
解析入口做模糊测试；不变量另有 proptest 性质测试，随 `cargo test --workspace` 运行。

[cargo-fuzz]: https://github.com/rust-fuzz/cargo-fuzz

## 准备

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz
```

`fuzz/` 是独立的 workspace（已从根 workspace 排除），不影响稳定版构建。引擎里只供模糊测试使用的
接口在 `crates/hng-engine/src/fuzz_api.rs`，只有 cargo-fuzz 设置 `--cfg fuzzing` 时才编译。

## 运行

```sh
# 全部目标各跑 60 秒（CI 里的“fuzz smoke”就是这条命令），发现问题时退出码非 0
fuzz/scripts/run_all.sh 60

# 只跑某几个目标、每个 10 分钟
fuzz/scripts/run_all.sh 600 dns_answer http_response

# 手动运行单个目标（在 fuzz/ 目录下）
cd fuzz
python3 -I scripts/gen_seeds.py corpus          # 生成初始语料
cargo +nightly fuzz run router_json corpus/router_json -s none --debug-assertions -- \
  -rss_limit_mb=2048 -timeout=5 -max_len=16384 -dict=dict/router.dict -max_total_time=600
```

- `-s none`：引擎 `#![deny(unsafe_code)]`，用 AddressSanitizer 收益不大，关掉后速度快好几倍；
  `--debug-assertions` 打开整数溢出检查。
- `-timeout=5`：单个输入超过 5 秒即视为卡死/平方级复杂度；`-rss_limit_mb=2048`：内存上限。
- 字典在 `fuzz/dict/`，初始语料由 `fuzz/scripts/gen_seeds.py` 从 `testlab/sim/` 的模拟设备和
  常见设备的真实输出生成。`corpus/`、`artifacts/` 已在 `.gitignore` 中，不提交。

## 复现与最小化

```sh
cd fuzz
cargo +nightly fuzz run <目标> artifacts/<目标>/crash-xxxx -s none     # 复现
cargo +nightly fuzz tmin <目标> artifacts/<目标>/crash-xxxx -s none    # 最小化输入
cargo +nightly fuzz cmin <目标> corpus/<目标> -s none                  # 精简语料
```

修复时：在引擎里改根因，把（最小化后的）输入写成单元测试放在对应模块的 `tests` 里，然后重新跑该目标。

## 目标一览

| 目标 | 覆盖的解析 | 目标内断言的不变量 |
|---|---|---|
| `dns_answer` | DNS 应答（劫持检测、DoH） | 不 panic；压缩指针环能终止 |
| `mdns_packet` | mDNS 报文 → 设备记录 | 每类条数 ≤ 32，追问类型 ≤ 128 |
| `ssdp_response` | SSDP 回应 → 设备记录 | 条数上限；LOCATION 只能指向回应者自己 |
| `upnp_xml` | UPnP 描述/SOAP 的 XML 标签、controlURL、LOCATION | 文本无换行且有长度上限 |
| `http_response` | HTTP 状态行/头部/chunked 解码、HTML 标题 | 解码后 body 不大于输入 |
| `http_progress` | 读取循环的增量“是否读完”判断 | 与一次性判断一致，与切分方式无关 |
| `cookie_jar` | 适配器 Cookie 罐 | 不 panic、不卡死 |
| `router_json` | 小米/TP-Link/中兴响应 JSON/XML、字段解码 | 会话令牌只含 URL 安全字符；型号等字符串无控制字符、有长度上限 |
| `router_rules` | 路由器配置 → RT-* 规则 → 一键修复计划 | “删除端口转发”的规则必须与设备上的某条规则一一对应 |
| `router_fingerprint` | 设备线索 → 指纹/品牌/适配器选择/设备识别/固件漏洞 | 不 panic、不卡死 |
| `fwvuln` | 型号归一化、版本比较、漏洞库匹配 | 版本比较反对称 |
| `banner` | telnet IAC、欢迎信息与 Redis/memcached/RTSP/MQTT/ADB 应答分类 | 详情文本无控制字符 |
| `nbstat` | NetBIOS 节点状态应答 | 名称长度上限 |
| `dhcp_offer` | DHCP OFFER | 不 panic |
| `wifi_ies` | 802.11 RSN/WPA/WPS 信息元素 | 不 panic |
| `wifi_text` | nmcli、system_profiler 输出 | 不 panic |
| `arp_neighbors`、`os_text` | ARP 表、注册表/networksetup/resolvectl/nmcli 输出 | 解析出的服务名通过校验时不含危险字符 |
| `x509_cert` | 证书主题/签发者、证书链校验 | 不 panic |
| `store_load` | 被篡改的加密存储文件、State JSON | 无密钥时无法通过 AEAD 校验 |
| `fix_backup` | 一键修复备份 JSON、还原命令 | 校验通过的备份生成的命令参数不含换行/NUL |
| `report_html` | 报告 HTML | 任意设备字符串都不改变 HTML 结构（`< > " '` 个数与基线相同） |

## 新增目标

1. 解析逻辑若埋在 async 网络代码里，先提取成纯函数（行为不变）；私有函数改 `pub(crate)`，
   在 `fuzz_api.rs` 里加一个窄包装。
2. 在 `fuzz/fuzz_targets/` 新建目标、在 `fuzz/Cargo.toml` 加 `[[bin]]`，在
   `gen_seeds.py` 里加几份真实样本，在 `run_all.sh` 里按真实上限设置 `max_len`。
3. 能写成断言的安全性质（上限、只指向自己、转义）都写进目标里，而不只是“不崩溃”。

## 磁盘

模糊测试构建很大（`fuzz/target` 数 GB）。用完后：

```sh
rm -rf fuzz/target fuzz/artifacts fuzz/corpus
```
