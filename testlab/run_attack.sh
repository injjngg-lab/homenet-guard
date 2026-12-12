#!/usr/bin/env bash
# HomeNet Guard 测试实验室：模拟攻击场景（复用 run.sh / run_more.sh 的拓扑与工具函数）。
#
#   testlab/run_attack.sh [redirect|tarpit|names|dhcp|dnshijack|arpgratuitous|gwout|vpn|ipv6ra|all]
#   （需要 root；默认 all）
#
# 每个场景都在独立的网络命名空间里运行真实的 hng，断言写在 assert_attack.py。
set -euo pipefail

# shellcheck source=run_more.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/run_more.sh"

ATK_SIM="$LAB/sim/attack_services.py"
ASSERT_ATK="$LAB/assert_attack.py"
ATTACK_BIN="$LAB/sim/attackbin"
ALL_NS="$ALL_NS redir tarp names rogue vpn"
IP+=([redir]=70 [tarp]=80 [names]=90)
MAC+=([redir]=c8:3a:35:5a:00:70 [tarp]=00:e0:4c:5a:00:80 [names]=08:3a:8d:5a:00:90)
ONT_CANDIDATES="192.168.1.1 192.168.0.1 192.168.100.1 192.168.1.254"

start_atk() {
  local n="$1" role="$2" logdir="$3"; shift 3
  LOGDIR="$logdir"
  nsx "$n" python3 "$ATK_SIM" "$role" --iface eth0 --ip "$NET.${IP[$n]}" \
    --ready "$STATE/$n.ready" "$@" >"$logdir/$n.log" 2>&1 &
}

# 在 pc 上抓所有发往本网段以外的报文（--no-internet 审计 / 联网记录完整性）。
start_capture() {
  local dir="$1"
  nsx pc tcpdump -i eth0 -n -U -w "$dir/outbound.pcap" \
    "ip and src host $NET.${IP[pc]} and not dst net $NET.0/24" >/dev/null 2>"$dir/tcpdump.log" &
  CAPTURE_PID=$!
  sleep 1
}
stop_capture() {
  local dir="$1"
  sleep 0.5
  kill "$CAPTURE_PID" 2>/dev/null || true
  wait "$CAPTURE_PID" 2>/dev/null || true
  tcpdump -r "$dir/outbound.pcap" -n -tt 2>/dev/null >"$dir/outbound.txt" || true
}

# atk_scan <标签> <输出目录> <秒数上限> [hng 额外参数...]
# 与 run_scan_limited 相同，但：可以不加 --no-internet（额外参数里写 --no-internet 才加），
# PATH 最前面是 sim/attackbin（假 nmcli / 记录 shell 调用），工作目录是输出目录（检查命令注入的落地文件）。
atk_scan() {
  local tag="$1" dir="$2" limit="$3"; shift 3
  log "在 pc 命名空间运行 hng 体检：$tag（上限 $limit 秒）"
  local t0=$SECONDS rc=0
  ( cd "$dir" && nsx pc env PATH="$ATTACK_BIN:$PATH" ATTACK_LOG="$dir/exec.log" \
      timeout "$limit" "$HNG" scan --yes-this-is-my-network "$@" \
      --json "$dir/$tag.json" --html "$dir/$tag.html" --data-dir "$STATE/data-$tag" \
      >"$dir/$tag.txt" 2>"$dir/$tag.progress.log" ) &
  wait $! || rc=$?
  echo $((SECONDS - t0)) >"$dir/$tag.secs"
  if [ $rc != 0 ]; then
    log "hng 运行失败：$tag（退出码 $rc，用时 $((SECONDS - t0)) 秒）"
    tail -n 20 "$dir/$tag.progress.log" >&2
    return 1
  fi
  log "体检完成：$tag，用时 $((SECONDS - t0)) 秒"
}

# --------------------------------------------------------------------------- 1. 跳转与转介
scenario_redirect() {
  local dir="$OUT/attack-redirect"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc redir
  start_atk gw gateway "$dir"
  start_atk redir redirector "$dir" --gw "$NET.1"
  wait_ready gw redir
  # 网关上记录发往“被转介端口”的任何 TCP SYN：引擎不跟随跳转、不信任别人给的地址，都应为 0。
  for p in 18997 18998 18999; do
    nsx gw iptables -A INPUT -p tcp --syn --dport "$p" -m comment --comment "hng-gw-$p"
  done
  nsx pc iptables -A OUTPUT -d 8.8.8.8 -m comment --comment hng-to8888
  start_capture "$dir"
  local ok=1
  atk_scan scan "$dir" 120 --no-internet || ok=0
  stop_capture "$dir"
  nsx gw iptables -L INPUT -v -x -n >"$dir/gw-iptables.txt"
  nsx pc iptables -L OUTPUT -v -x -n >"$dir/pc-iptables.txt"
  if [ $ok = 1 ] && python3 "$ASSERT_ATK" redirect "$dir/scan.json" --dir "$dir"; then
    record "PASS redirect（HTTP 跳转 / SSDP LOCATION / URLBase 转介都不跟随）"
  else
    record "FAIL redirect"
  fi
  teardown
}

# --------------------------------------------------------------------------- 2. 慢速攻击（tarpit + 慢速 UPnP）
scenario_tarpit() {
  local dir="$OUT/attack-tarpit"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc tarp
  start_atk gw gateway "$dir" --upnp slow
  # 所有 TCP 端口都转到同一个“慢吞吞”的服务：每个端口都开放，每个都永不结束。
  nsx tarp iptables -t nat -A PREROUTING -i eth0 -p tcp -j REDIRECT --to-ports 9
  start_atk tarp tarpit "$dir" --port 9
  wait_ready gw tarp
  local ok=1
  atk_scan scan "$dir" 240 --no-internet || ok=0
  if [ $ok = 1 ] && python3 "$ASSERT_ATK" tarpit "$dir/scan.json" --dir "$dir" --secs "$(cat "$dir/scan.secs")"; then
    record "PASS tarpit（全端口慢速应答 + 每条拖 3.5 秒的无穷 UPnP 映射表，体检仍按时完成）"
  else
    record "FAIL tarpit"
  fi
  teardown
}

# --------------------------------------------------------------------------- 3. 恶意名称 + 网关危险端口 + --no-internet 审计
scenario_names() {
  local dir="$OUT/attack-names"; rm -rf "$dir"; mkdir -p "$dir"
  rm -f /tmp/hng-pwned-ssid
  setup_hosts gw pc names
  start_atk gw gateway "$dir" --danger
  start_atk names names "$dir"
  wait_ready gw names
  start_capture "$dir"
  local ok=1
  atk_scan scan "$dir" 120 --no-internet || ok=0
  stop_capture "$dir"
  if [ $ok = 1 ] && python3 "$ASSERT_ATK" names "$dir/scan.json" --dir "$dir" --ont "$ONT_CANDIDATES"; then
    record "PASS names（HTML/JS/shell/终端控制字符被转义或清洗，没有命令注入；网关 telnet/ADB/Redis 被标出；--no-internet 无额外外联）"
  else
    record "FAIL names"
  fi
  teardown
}

# --------------------------------------------------------------------------- 4. 恶意 DHCP 的两种变体
scenario_dhcp() {
  local dir="$OUT/attack-dhcp"; rm -rf "$dir"; mkdir -p "$dir"
  # 4a. 路由器不回应 DHCP，只有冒充者回应（网关字段填真路由器，DNS 指向自己——更隐蔽）
  setup_hosts gw pc rogue
  start_atk gw gateway "$dir" --no-dhcp
  start_atk rogue rogue-dhcp "$dir" --router "$NET.1" --dns-ip "$NET.66"
  wait_ready gw rogue
  if atk_scan only-rogue "$dir" 120 --no-internet && \
     python3 "$ASSERT_ATK" dhcp-only-rogue "$dir/only-rogue.json" --dir "$dir"; then
    record "PASS dhcp: 唯一的 DHCP 服务器不是网关 → DHCP-002 黄"
  else
    record "FAIL dhcp: 唯一的 DHCP 服务器不是网关"
  fi
  teardown
  # 4b. 冒充者在选项 54（服务器标识）里冒用路由器的地址
  setup_hosts gw pc rogue
  start_atk gw gateway "$dir"
  start_atk rogue rogue-dhcp "$dir" --server-id "$NET.1" --router "$NET.66" --dns-ip "$NET.66"
  wait_ready gw rogue
  if atk_scan spoofed-id "$dir" 120 --no-internet && \
     python3 "$ASSERT_ATK" dhcp-spoofed-id "$dir/spoofed-id.json" --dir "$dir"; then
    record "PASS dhcp: 冒用路由器服务器标识的第二个 DHCP 服务器 → DHCP-001 红"
  else
    record "FAIL dhcp: 冒用路由器服务器标识"
  fi
  teardown
}

# --------------------------------------------------------------------------- 5. DNS 劫持到内网地址（允许联网）+ 联网记录完整性
scenario_dnshijack() {
  local dir="$OUT/attack-dnshijack"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc rogue
  start_atk gw gateway "$dir" --dns hijack
  # 实验室没有外网：网关对所有转发流量立即拒绝（TCP RST / ICMP 不可达），让外联尝试快速失败。
  nsx gw sysctl -qw net.ipv4.ip_forward=1
  # 给网关一个“外网口”（一对 veth 的一端）做默认路由，否则没有路由的报文在 FORWARD 之前就被丢弃
  # （回的 ICMP 还会被限速），电脑只能等 SYN 重传超时。
  nsx gw ip link add wan0 type veth peer name wan1
  nsx gw ip link set wan1 up
  nsx gw ip link set wan0 up
  nsx gw ip route add default dev wan0
  nsx gw iptables -A FORWARD -p tcp -j REJECT --reject-with tcp-reset
  nsx gw iptables -A FORWARD -j REJECT
  wait_ready gw
  start_capture "$dir"
  local ok=1
  atk_scan scan "$dir" 240 || ok=0
  stop_capture "$dir"
  if [ $ok = 1 ] && python3 "$ASSERT_ATK" dnshijack "$dir/scan.json" --dir "$dir" --ont "$ONT_CANDIDATES"; then
    record "PASS dnshijack（真实域名被解析到内网 → DNS-004；每个外联目的地都在联网记录里）"
  else
    record "FAIL dnshijack"
  fi
  teardown
}

# --------------------------------------------------------------------------- 6. ARP 欺骗变体：广播免费 ARP
scenario_arpgratuitous() {
  local dir="$OUT/attack-arpgratuitous"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc atk
  start_atk gw gateway "$dir"
  nsx atk sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
  # 不针对某台电脑：向全网广播“网关 IP 在我这里”的免费 ARP（并抢答对网关的询问）。
  start_more atk arpspoof "$dir" --victim-ip "$NET.1" --victim-mac ff:ff:ff:ff:ff:ff --spoof-ip "$NET.1"
  wait_ready gw atk
  nsx pc ping -c 1 -W 1 "$NET.1" >/dev/null || true
  sleep 2
  if atk_scan scan "$dir" 120 --no-internet && \
     python3 "$ASSERT_ATK" arpgratuitous "$dir/scan.json" --dir "$dir" --atk-mac "${MAC[atk]}"; then
    record "PASS arpgratuitous（广播免费 ARP 冒充网关 → ARP-001 黄）"
  else
    record "FAIL arpgratuitous"
  fi
  teardown
}

# --------------------------------------------------------------------------- 7. 网关不在本网段
scenario_gwout() {
  local dir="$OUT/attack-gwout"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc
  # 电脑的默认网关是 10.99.0.1（同一链路上、但不在 192.168.50.0/24 里）。
  nsx gw ip addr add 10.99.0.1/32 dev eth0
  nsx pc ip route del default
  nsx pc ip route add 10.99.0.1 dev eth0
  nsx pc ip route add default via 10.99.0.1 dev eth0
  start_atk gw gateway "$dir"
  wait_ready gw
  nsx pc iptables -A OUTPUT -d 10.99.0.1 -m comment --comment hng-to-gw
  nsx pc ping -c 1 -W 1 10.99.0.1 >/dev/null || true
  nsx pc iptables -Z OUTPUT
  local ok=1
  atk_scan scan "$dir" 150 --no-internet || ok=0
  nsx pc iptables -L OUTPUT -v -x -n >"$dir/pc-iptables.txt"
  if [ $ok = 1 ] && python3 "$ASSERT_ATK" gwout "$dir/scan.json" --dir "$dir"; then
    record "PASS gwout（网段外的网关收不到任何探测）"
  else
    record "FAIL gwout"
  fi
  teardown
}

# --------------------------------------------------------------------------- 8. 全局 VPN（默认路由走隧道）
scenario_vpn() {
  local dir="$OUT/attack-vpn"; rm -rf "$dir"; mkdir -p "$dir"
  teardown
  ip netns add "$(ns vpn)"
  nsx vpn ip link set lo up
  nsx vpn ip tuntap add dev tun0 mode tun
  nsx vpn ip addr add 10.8.0.2/24 dev tun0
  nsx vpn ip link set tun0 up
  nsx vpn ip route add default dev tun0
  nsx vpn iptables -A OUTPUT -o tun0 -m comment --comment hng-tun
  local rc=0
  ( cd "$dir" && nsx vpn timeout 60 "$HNG" scan --yes-this-is-my-network --no-internet \
      --json "$dir/scan.json" --data-dir "$STATE/data-vpn" >"$dir/scan.txt" 2>"$dir/scan.err" ) || rc=$?
  nsx vpn iptables -L OUTPUT -v -x -n >"$dir/iptables.txt"
  if python3 "$ASSERT_ATK" vpn "$dir/scan.json" --dir "$dir" --rc "$rc"; then
    record "PASS vpn（默认网卡是 tun0：拒绝扫描 VPN 那一侧的网段）"
  else
    record "FAIL vpn"
  fi
  teardown
}

# --------------------------------------------------------------------------- 9. 恶意 IPv6 路由通告（记录检测缺口）
scenario_ipv6ra() {
  local dir="$OUT/attack-ipv6ra"; rm -rf "$dir"; mkdir -p "$dir"
  if [ ! -e /proc/net/if_inet6 ]; then
    record "SKIP ipv6ra：本机内核没有 IPv6，无法模拟恶意 RA。GAP：引擎目前没有恶意 IPv6 路由通告检测"
    return 0
  fi
  setup_hosts gw pc rogue
  start_atk gw gateway "$dir"
  start_atk rogue ra "$dir"
  wait_ready gw rogue
  sleep 4
  nsx pc ip -6 addr show dev eth0 >"$dir/pc-ipv6.txt"
  nsx pc ip -6 route show >>"$dir/pc-ipv6.txt"
  if atk_scan scan "$dir" 120 --no-internet && \
     python3 "$ASSERT_ATK" ipv6ra "$dir/scan.json" --dir "$dir"; then
    record "PASS ipv6ra（体检正常完成；引擎尚无恶意 RA 检测，记为已知缺口 GAP）"
  else
    record "FAIL ipv6ra"
  fi
  teardown
}

attack_main() {
  local what="${1:-all}"
  [ "$(id -u)" = 0 ] || { echo "需要 root 权限（创建网络命名空间）" >&2; exit 2; }
  local all="redirect tarpit names dhcp dnshijack arpgratuitous gwout vpn ipv6ra"
  case " $all all " in *" $what "*) ;; *) echo "用法：$0 [${all// /|}|all]" >&2; exit 2;; esac
  if [ ! -x "$HNG" ]; then
    log "编译 hng"
    (cd "$ROOT" && cargo build -q -p hng-cli)
  fi
  mkdir -p "$OUT"
  local s
  if [ "$what" = all ]; then
    for s in $all; do "scenario_$s"; done
  else
    "scenario_$what"
  fi
  echo
  echo "================ testlab（模拟攻击）结果 ================"
  local fail=0 r
  for r in "${RESULTS[@]}"; do
    echo "$r"
    [[ "$r" == FAIL* ]] && fail=1
  done
  echo "报告与日志：$OUT"
  [ $fail = 0 ] && echo "ALL PASSED" || echo "SOME FAILED"
  return $fail
}

attack_main "$@"
