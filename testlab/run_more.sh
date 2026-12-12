#!/usr/bin/env bash
# HomeNet Guard 测试实验室：扩展场景（复用 run.sh 的拓扑与工具函数）。
#
#   testlab/run_more.sh [arpspoof|arpchange|doublenat|cgnat|services|hostile|scope|all]  （需要 root；默认 all）
#
# 环境变量与 run.sh 相同：HNG=<hng 路径>、GW_DHCP 不使用（扩展场景的路由器 DHCP 一律用 Python 模拟）。
set -euo pipefail

# shellcheck source=run.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/run.sh"

MORE="$LAB/sim/more_services.py"
ASSERT_MORE="$LAB/assert_more.py"
ALL_NS="$ALL_NS atk srv iotb unk evil ont pub pubgw big biggw"

#   atk   ARP 欺骗者   Realtek OUI       00:E0:4C
#   srv   家用服务器   Synology OUI      00:11:32
#   iotb  可疑 IoT     Espressif OUI     08:3A:8D
#   unk   未知设备     不在 OUI 表中     A0:B1:C2
#   evil  恶意设备     Tenda OUI         C8:3A:35
#   ont   上游光猫     Huawei OUI        00:25:9E（不在交换机上，接在路由器的 WAN 口）
IP+=([atk]=66 [srv]=50 [iotb]=41 [unk]=60 [evil]=99)
MAC+=([atk]=00:e0:4c:66:00:66 [srv]=00:11:32:5a:00:50 [iotb]=08:3a:8d:5a:00:41
      [unk]=a0:b1:c2:5a:00:60 [evil]=c8:3a:35:5a:00:99)
ONT_MAC=00:25:9e:5a:01:01
NEW_GW_MAC=00:25:9e:5a:00:01   # arpchange：第二次体检时网关换成的 MAC（华为 OUI）

# 搭一个只含指定主机的局域网（交换机 + 各主机命名空间），不启动任何服务。
setup_hosts() {
  teardown
  rm -f "$STATE"/*.ready
  log "搭建模拟家庭网络：$*"
  ip netns add "$(ns sw)"
  nsx sw ip link set lo up
  nsx sw ip link add br0 type bridge
  nsx sw ip link set br0 type bridge mcast_snooping 0
  nsx sw ip link set br0 up
  local n
  for n in "$@"; do add_host "$n"; done
  mkdir -p "/etc/netns/$(ns pc)"
  printf 'nameserver %s.1\n' "$NET" >"/etc/netns/$(ns pc)/resolv.conf"
}

# start_more <主机> <角色> <日志目录> [角色参数...]
start_more() {
  local n="$1" role="$2" logdir="$3"; shift 3
  LOGDIR="$logdir"
  nsx "$n" python3 "$MORE" "$role" --iface eth0 --ip "$NET.${IP[$n]}" \
    --ready "$STATE/$n.ready" "$@" >"$logdir/$n.log" 2>&1 &
}

# run.sh 的 start_service 的简化版：只用 services.py（clean 配置）启动摄像头/IoT。
start_clean() {
  local n="$1" logdir="$2"
  LOGDIR="$logdir"
  nsx "$n" python3 "$SIM" "${ROLE[$n]}" --profile clean --iface eth0 \
    --ip "$NET.${IP[$n]}" --ready "$STATE/$n.ready" >"$logdir/$n.log" 2>&1 &
}

# run_scan_limited <标签> <数据目录> <输出目录> <秒数上限> —— 与 run.sh 的 run_scan 相同，但有更短的超时，
# 并把实际用时写到 <标签>.secs。
run_scan_limited() {
  local tag="$1" datadir="$2" dir="$3" limit="$4"
  log "在 pc 命名空间运行 hng 体检：$tag（上限 $limit 秒）"
  local t0=$SECONDS rc=0
  nsx pc timeout "$limit" "$HNG" scan --yes-this-is-my-network --no-internet \
      --json "$dir/$tag.json" --html "$dir/$tag.html" --data-dir "$datadir" \
      >"$dir/$tag.txt" 2>"$dir/$tag.progress.log" &
  wait $! || rc=$?
  echo $((SECONDS - t0)) >"$dir/$tag.secs"
  if [ $rc != 0 ]; then
    log "hng 运行失败：$tag（退出码 $rc，用时 $((SECONDS - t0)) 秒）"
    tail -n 20 "$dir/$tag.progress.log" >&2
    return 1
  fi
  log "体检完成：$tag，用时 $((SECONDS - t0)) 秒"
}

# ---------------------------------------------------------------- 1a. ARP 欺骗
scenario_arpspoof() {
  local dir="$OUT/arpspoof"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc cam atk
  start_more gw gateway "$dir"
  start_clean cam "$dir"
  # 攻击者转发被截获的流量（不发 ICMP 重定向），受害者照常上网——真实中间人的样子。
  nsx atk sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
  start_more atk arpspoof "$dir" --victim-ip "$NET.${IP[pc]}" --victim-mac "${MAC[pc]}" --spoof-ip "$NET.1"
  wait_ready gw cam atk
  # 受害者先正常访问一次网关（邻居表里有网关条目），随后被定向 ARP 应答覆盖。
  nsx pc ping -c 1 -W 1 "$NET.1" >/dev/null || true
  sleep 2
  nsx pc ip neigh show "$NET.1" | tee "$dir/neigh-before.txt" >&2
  if run_scan scan "$STATE/data-arpspoof" "$dir" && \
     nsx pc ip neigh show >"$dir/neigh-after.txt" && \
     python3 "$ASSERT_MORE" arpspoof "$dir/scan.json" --atk-mac "${MAC[atk]}"; then
    record "PASS arpspoof (ARP-001)"
  else
    record "FAIL arpspoof (ARP-001)"
  fi
  teardown
}

# ---------------------------------------------------------------- 1b. 网关 MAC 与上次不同
scenario_arpchange() {
  local dir="$OUT/arpchange"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc cam iot
  start_more gw gateway "$dir"
  start_clean cam "$dir"; start_clean iot "$dir"
  wait_ready gw cam iot
  sleep 1
  local dd="$STATE/data-arpchange"
  if run_scan scan1 "$dd" "$dir" && python3 "$ASSERT_MORE" arpchange1 "$dir/scan1.json"; then
    record "PASS arpchange: first scan (ARP-001 green)"
  else
    record "FAIL arpchange: first scan (ARP-001 green)"
  fi
  log "把网关的 MAC 从 ${MAC[gw]} 换成 $NEW_GW_MAC，并清空 pc 的邻居表"
  nsx gw ip link set eth0 down
  nsx gw ip link set eth0 address "$NEW_GW_MAC"
  nsx gw ip link set eth0 up
  nsx pc ip neigh flush dev eth0
  sleep 1
  if run_scan scan2 "$dd" "$dir" && \
     python3 "$ASSERT_MORE" arpchange2 "$dir/scan2.json" --old-mac "${MAC[gw]}" --new-mac "$NEW_GW_MAC"; then
    record "PASS arpchange: gateway MAC changed (ARP-002)"
  else
    record "FAIL arpchange: gateway MAC changed (ARP-002)"
  fi
  teardown
}

# ---------------------------------------------------------------- 2. 双层 NAT + 上游光猫
scenario_doublenat() {
  local dir="$OUT/doublenat"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc
  # 光猫：独立命名空间，用一根 veth 直接接到路由器的 WAN 口（192.168.1.0/24，与家里的 LAN 不同网段）。
  ip netns add "$(ns ont)"
  ip link add wan0 netns "$(ns gw)" type veth peer name eth0 netns "$(ns ont)"
  nsx ont ip link set lo up
  nsx ont ip link set eth0 address "$ONT_MAC"
  nsx ont ip addr add 192.168.1.1/24 dev eth0
  nsx ont ip link set eth0 up
  nsx gw ip addr add 192.168.1.2/24 dev wan0
  nsx gw ip link set wan0 up
  nsx gw ip route add default via 192.168.1.1
  nsx gw sysctl -qw net.ipv4.ip_forward=1
  nsx gw iptables -t nat -A POSTROUTING -o wan0 -j MASQUERADE
  # 路由器 UPnP 报告的外网地址就是它 WAN 口的私有地址（双层 NAT 的典型表现）
  start_more gw gateway "$dir" --wan-ip 192.168.1.2
  LOGDIR="$dir"
  nsx ont python3 "$MORE" ont --iface eth0 --ip 192.168.1.1 --ready "$STATE/ont.ready" >"$dir/ont.log" 2>&1 &
  wait_ready gw ont
  sleep 1
  if run_scan scan "$STATE/data-doublenat" "$dir" && python3 "$ASSERT_MORE" doublenat "$dir/scan.json"; then
    record "PASS doublenat"
  else
    record "FAIL doublenat"
  fi
  teardown
}

# ---------------------------------------------------------------- 3. 运营商级 NAT + NAT-PMP
scenario_cgnat() {
  local dir="$OUT/cgnat"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc cam iot
  start_more gw gateway "$dir" --wan-ip 100.72.3.4 --mappings dirty --natpmp
  start_clean cam "$dir"; start_clean iot "$dir"
  wait_ready gw cam iot
  sleep 1
  if run_scan scan "$STATE/data-cgnat" "$dir" && python3 "$ASSERT_MORE" cgnat "$dir/scan.json"; then
    record "PASS cgnat"
  else
    record "FAIL cgnat"
  fi
  teardown
}

# ---------------------------------------------------------------- 4. 各类危险服务
scenario_services() {
  local dir="$OUT/services"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc srv iotb unk
  start_more gw gateway "$dir"
  start_more srv srv "$dir"
  start_more iotb iotbad "$dir"
  start_more unk vnc "$dir"
  wait_ready gw srv iotb unk
  sleep 1
  if run_scan scan "$STATE/data-services" "$dir" && python3 "$ASSERT_MORE" services "$dir/scan.json"; then
    record "PASS services"
  else
    record "FAIL services"
  fi
  teardown
}

# ---------------------------------------------------------------- 5. 恶意设备（健壮性与安全）
scenario_hostile() {
  local dir="$OUT/hostile"; rm -rf "$dir"; mkdir -p "$dir"
  setup_hosts gw pc evil
  # 路由器不开 UPnP：这样恶意设备伪造的 IGD（controlURL 指向 8.8.8.8 / file://）一定会被尝试并必须被拒绝。
  start_more gw gateway "$dir" --no-upnp
  start_more evil hostile "$dir"
  wait_ready gw evil
  # pc 出方向计数：发往 8.8.8.8 的任何报文；发往非 192.168/16 的 TCP SYN（--no-internet 下应为 0）。
  nsx pc iptables -A OUTPUT -d 8.8.8.8 -m comment --comment hng-to8888
  nsx pc iptables -A OUTPUT -p tcp --syn ! -d 192.168.0.0/16 -m comment --comment hng-syn-public
  nsx pc tcpdump -i eth0 -n -U -w "$dir/to-8.8.8.8.pcap" host 8.8.8.8 >/dev/null 2>"$dir/tcpdump.log" &
  local tcpd=$!
  sleep 1
  local ok=1
  run_scan_limited scan "$STATE/data-hostile" "$dir" 120 || ok=0
  sleep 0.5
  kill "$tcpd" 2>/dev/null || true; wait "$tcpd" 2>/dev/null || true
  nsx pc iptables -L OUTPUT -v -x -n >"$dir/iptables-counters.txt"
  local to8888 synpub pcap
  to8888="$(awk '/hng-to8888/ {print $1}' "$dir/iptables-counters.txt")"
  synpub="$(awk '/hng-syn-public/ {print $1}' "$dir/iptables-counters.txt")"
  pcap="$(tcpdump -r "$dir/to-8.8.8.8.pcap" -n 2>/dev/null | wc -l)"
  log "iptables：发往 8.8.8.8 的报文 $to8888 个，发往公网的 TCP SYN $synpub 个；tcpdump 抓到 8.8.8.8 相关报文 $pcap 个"
  [ "$pcap" = 0 ] || ok=0
  if [ $ok = 1 ] && python3 "$ASSERT_MORE" hostile "$dir/scan.json" --html "$dir/scan.html" \
       --secs "$(cat "$dir/scan.secs")" --to8888 "$to8888" --syn-public "$synpub"; then
    record "PASS hostile"
  else
    record "FAIL hostile"
  fi
  teardown
}

# ---------------------------------------------------------------- 6. 安全边界：公网网段 / 过大的私有网段
# scope_case <标签> <本机命名空间> <对端命名空间> <本机地址/前缀> <对端地址> <预期错误片段>
scope_case() {
  local tag="$1" me="$2" peer="$3" cidr="$4" peer_ip="$5" want="$6" dir="$OUT/scope"
  ip netns add "$(ns "$me")"
  ip netns add "$(ns "$peer")"
  ip link add eth0 netns "$(ns "$me")" type veth peer name eth0 netns "$(ns "$peer")"
  nsx "$me" ip link set lo up
  nsx "$peer" ip link set lo up
  nsx "$me" ip addr add "$cidr" dev eth0
  nsx "$peer" ip addr add "$peer_ip/${cidr#*/}" dev eth0
  nsx "$me" ip link set eth0 up
  nsx "$peer" ip link set eth0 up
  nsx "$me" ip route add default via "$peer_ip"
  nsx "$me" iptables -A OUTPUT -o eth0 -p tcp --syn -m comment --comment hng-syn
  nsx "$me" iptables -A OUTPUT -o eth0 -p udp -m comment --comment hng-udp
  sleep 1
  local rc=0
  nsx "$me" timeout 60 "$HNG" scan --yes-this-is-my-network --no-internet \
    --json "$dir/$tag.json" --data-dir "$STATE/data-$tag" >"$dir/$tag.txt" 2>"$dir/$tag.err" || rc=$?
  nsx "$me" iptables -L OUTPUT -v -x -n >"$dir/$tag.iptables.txt"
  local syn udp
  syn="$(awk '/hng-syn/ {print $1}' "$dir/$tag.iptables.txt")"
  udp="$(awk '/hng-udp/ {print $1}' "$dir/$tag.iptables.txt")"
  echo "=== scope/$tag：本机 $cidr，退出码 $rc，TCP SYN $syn 个，UDP $udp 个"
  echo "  stderr：$(tr '\n' ' ' <"$dir/$tag.err")"
  local fails=0
  chk() { if eval "$1"; then echo "  [ok]   $2"; else echo "  [FAIL] $2"; fails=$((fails + 1)); fi; }
  chk '[ "$rc" != 0 ] && [ "$rc" != 124 ]' "hng 拒绝运行（非 0 退出码，且不是超时；实际 $rc）"
  chk 'grep -q -- "$want" "$dir/$tag.err"' "中文错误信息包含「$want」"
  chk 'grep -q -- "${cidr}" "$dir/$tag.err"' "错误信息中指出网段 $cidr"
  chk '[ "$syn" = 0 ]' "本机命名空间没有发出任何 TCP SYN（实际 $syn）"
  chk '[ "$udp" = 0 ]' "本机命名空间没有发出任何 UDP 报文（实际 $udp）"
  chk '[ ! -e "$dir/$tag.json" ]' "没有生成报告"
  return $fails
}

scenario_scope() {
  local dir="$OUT/scope"; rm -rf "$dir"; mkdir -p "$dir"
  teardown
  log "安全边界：在公网网段 1.2.3.0/24 和过大的私有网段 10.20.0.0/16 中运行 hng"
  if scope_case public pub pubgw 1.2.3.10/24 1.2.3.1 "不是私有地址段，已拒绝扫描"; then
    record "PASS scope: public subnet refused"
  else
    record "FAIL scope: public subnet refused"
  fi
  if scope_case private16 big biggw 10.20.0.10/16 10.20.0.1 "过大（超过 /22），不像家庭网络，已拒绝扫描"; then
    record "PASS scope: /16 private subnet refused"
  else
    record "FAIL scope: /16 private subnet refused"
  fi
  teardown
}

more_main() {
  local what="${1:-all}"
  [ "$(id -u)" = 0 ] || { echo "需要 root 权限（创建网络命名空间）" >&2; exit 2; }
  local all="arpspoof arpchange doublenat cgnat services hostile scope"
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
  echo "================ testlab（扩展场景）结果 ================"
  local fail=0 r
  for r in "${RESULTS[@]}"; do
    echo "$r"
    [[ "$r" == FAIL* ]] && fail=1
  done
  echo "报告与日志：$OUT"
  [ $fail = 0 ] && echo "ALL PASSED" || echo "SOME FAILED"
  return $fail
}

# 被 run_attack.sh 等脚本 source 时只提供函数，不执行。
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  more_main "$@"
fi
