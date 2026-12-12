# fwvuln.json.gz — 数据来源与许可

`fwvuln.json.gz` 是 GW-CVE（固件已知漏洞）规则使用的离线数据，由 `scripts/build_fwvuln.py` 生成，
编译时内置进程序（`crates/hng-engine/src/fwvuln.rs`），扫描时不联网。

## 本版本

| 项目 | 值 |
| --- | --- |
| 获取日期 | 2026-12-12（文件内 `as_of` 字段） |
| 记录数 | 7353 条 CVE（其中 36 条在 CISA KEV 中，5578 条带 CVSS 基础分） |
| 文件大小 | 348,963 字节（gzip），解压后约 4.2 MB |
| SHA-256 | `1310453ca62a15dbad2fd724554567784780923d5d65c1a07f377833c7921c75` |

各品牌记录数（一条 CVE 可能涉及多个品牌；括号内为 KEV 条数）：
腾达 tenda 2107 (3)、D-Link dlink 1637 (18)、TOTOLINK totolink 1436 (0)、网件 netgear 1110 (7)、
TP-Link tplink 446 (6)、新华三 h3c 219 (0)、华硕 asus 134 (2)、中兴 zte 61 (0)、烽火 fiberhome 58 (0)、
锐捷 ruijie 43 (0)、小米 xiaomi 30 (0)、创维 skyworth 30 (0)、华为 huawei 28 (0)、水星 mercury 10 (0)、
诺基亚贝尔 nokia_sbell 8 (0)。

## 来源

1. **CVE List V5**（CVE Program 官方 JSON 记录）
   - 仓库：https://github.com/CVEProject/cvelistV5 （`git clone --depth 1`）
   - 提交：`a3a99750a768d88dee4e6a7a76dffb21cf6d6709`（2026-12-12T12:54:12Z），共 445,532 条记录
   - 许可：CVE Program Terms of Use（https://www.cve.org/Legal/TermsOfUse）。按该条款，MITRE 授予永久、全球、
     非独占、免费、不可撤销的版权许可，允许复制、制作衍生作品、公开展示与分发 CVE 内容，条件是在副本中保留
     MITRE 的版权声明与该许可。CVE® 是 The MITRE Corporation 的注册商标。
     记录中 CISA ADP（Vulnrichment）容器补充的 affected/CVSS 信息随 CVE 记录一同分发。
2. **CISA Known Exploited Vulnerabilities（KEV）目录**
   - 仓库：https://github.com/cisagov/kev-data （文件 `known_exploited_vulnerabilities.json`）
   - 提交：`1f882a9b12d36d6d3d0d29e6b0a02ddba7b501cb`（2026-12-12T07:00:06Z），catalogVersion `2026.12.11`，1826 条
   - 许可：CC0 1.0（仓库 LICENSE 文件已核对）。使用不代表 CISA/DHS 认可，不得使用 CISA 标志或 DHS 徽章。

未使用：nvd.nist.gov 与 www.cisa.gov 在构建环境中无法访问（代理拒绝），因此没有 NVD 的 CPE 配置和 NVD 评分；
CVSS 只取 CVE 记录内 CNA 或 CISA ADP 提供的分数（优先 3.1 > 3.0 > 4.0 > 2.0），很多旧记录没有 CVSS。

## 筛选方法（见 scripts/build_fwvuln.py）

- 只保留 `PUBLISHED` 状态的记录；
- `affected[].vendor` 匹配上述品牌，且 `product` 通过每个品牌的家用路由器/光猫型号白名单与排除表（排除手机、
  摄像头、NAS、交换机、企业防火墙、软件/App 等）；产品名必须含数字（"Router"、"Multiple Routers" 这类泛称不能
  对应到型号）；
- 对 vendor/product 为 "n/a" 的旧记录（多为 MITRE 分配），从英文描述中提取紧跟品牌名的型号（如
  "Tenda AC21 V16.03.08.15 ..."），以及唯一一处 "before/through X" 版本界限或 NETGEAR 式
  "This affects R7000 before 1.0.9.42, ..." 列表；这类条目标记 `src: "desc"`，引擎最多判为“可能受影响”；
- 每条保留：CVE 编号、发布日期、品牌键、原始 vendor/product、版本表达式（version/lessThan/lessThanOrEqual/
  versionType/status、defaultStatus）、CVSS 分数与等级、KEV 收录日期、英文描述（截断到 200 字符）。

## 重建

```sh
mkdir -p /tmp/fwv && cd /tmp/fwv
git clone --depth 1 --no-checkout https://github.com/CVEProject/cvelistV5 cvelist
git clone --depth 1 https://github.com/cisagov/kev-data kev
cd <仓库根目录>
python3 -I scripts/build_fwvuln.py /tmp/fwv/cvelist /tmp/fwv/kev/known_exploited_vulnerabilities.json \
    crates/hng-engine/data/fwvuln.json.gz --as-of YYYY-MM-DD
```

更新数据后同步修改本文件中的日期、提交号、记录数和 SHA-256。
