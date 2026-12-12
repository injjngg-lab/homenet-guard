#!/usr/bin/env bash
# HomeNet Guard 自动化测试实验室。
#
# 用 Linux 网络命名空间 + veth + 网桥搭一个模拟的家庭局域网（192.168.50.0/24），
# 在“pc”命名空间里运行真实的 hng 二进制，然后检查 JSON 报告。
#
#   testlab/run.sh [dirty|clean|all]     （需要 root；默认 all）
#
# 环境变量：HNG=<hng 路径>（默认 target/debug/hng，不存在时自动 cargo build）
#           KEEP_OUT=1 保留旧的 testlab/out
set -euo pipefail

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$LAB")"
HNG="${HNG:-$ROOT/target/debug/hng}"
OUT="$LAB/out"
SIM="$LAB/sim/services.py"
ASSERT="$LAB/assert_report.py"
P="hngl"                              # 命名空间前缀
NET="192.168.50"
ALL_NS="sw gw pc cam tv iot rogue new"
STATE="$(mktemp -d /tmp/hng-testlab.XXXXXX)"
# 路由器 DHCP 实现：dnsmasq（真实实现，默认；没有 dnsmasq 时退回 Python 模拟）或 python
GW_DHCP="${GW_DHCP:-$(command -v dnsmasq >/dev/null && echo dnsmasq || echo python)}"
LOGDIR="$STATE"

# 角色 → 命名空间名 / IP / MAC
#   gw    路由器   TP-Link OUI      00:14:78
#   pc    本机     Intel OUI        00:13:CE
#   cam   摄像头   Hikvision OUI    04:EE:CD
#   tv    电视盒子 Skyworth OUI     04:AB:08
#   iot   IoT 模块 Espressif OUI    08:3A:8D
#   rogue 冒充 DHCP（本地管理 MAC） 02:66:66
#   new   新设备   Espressif OUI    08:3A:F2
declare -A IP=([gw]=1 [pc]=10 [cam]=20 [tv]=30 [iot]=40 [rogue]=66 [new]=77)
declare -A MAC=(
  [gw]=00:14:78:5a:00:01 [pc]=00:13:ce:5a:00:10 [cam]=04:ee:cd:5a:00:20
  [tv]=04:ab:08:5a:00:30 [iot]=08:3a:8d:5a:00:40 [rogue]=02:66:66:5a:00:66
  [new]=08:3a:f2:5a:00:77)
declare -A ROLE=([gw]=gateway [cam]=camera [tv]=tvbox [iot]=iot [rogue]=rogue [new]=newdev)

log() { printf '\033[1;34m[testlab]\033[0m %s\n' "$*" >&2; }

ns() { echo "$P-$1"; }
nsx() { local n="$1"; shift; ip netns exec "$(ns "$n")" "$@"; }

teardown() {
  for n in $ALL_NS; do
    local name; name="$(ns "$n")"
    if ip netns list | awk '{print $1}' | grep -qx "$name"; then
      local pids; pids="$(ip netns pids "$name" 2>/dev/null || true)"
      if [ -n "$pids" ]; then
        kill $pids 2>/dev/null || true
        sleep 0.3
        kill -9 $(ip netns pids "$name" 2>/dev/null) 2>/dev/null || true
      fi
      ip netns del "$name" 2>/dev/null || true
    fi
  done
  rm -rf "/etc/netns/$(ns pc)"
}

cleanup() {
  local rc=$?
  teardown
  rm -rf "$STATE"
  exit $rc
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 加入一台主机：命名空间 + veth（另一端接到交换机命名空间里的网桥）
add_host() {
  local n="$1" name; name="$(ns "$1")"
  ip netns add "$name"
  ip link add "v-$n" netns "$(ns sw)" type veth peer name eth0 netns "$name"
  nsx sw ip link set "v-$n" master br0 up
  nsx "$n" ip link set lo up
  nsx "$n" ip link set eth0 address "${MAC[$n]}"
  nsx "$n" ip addr add "$NET.${IP[$n]}/24" dev eth0
  nsx "$n" ip link set eth0 up
  if [ "$n" != gw ]; then
    nsx "$n" ip route add default via "$NET.1"
  fi
}

start_service() {
  local n="$1" profile="$2" logdir="$3" extra=()
  LOGDIR="$logdir"
  if [ "$n" = gw ] && [ "$GW_DHCP" = dnsmasq ]; then
    # 路由器的 DHCP 用真实的 dnsmasq（只开 DHCP，port=0 关闭其 DNS；DNS 由模拟服务提供）
    nsx gw dnsmasq --keep-in-foreground --port=0 --interface=eth0 --bind-interfaces \
      --dhcp-range="$NET.100,$NET.199,255.255.255.0,1h" \
      --dhcp-option=option:router,"$NET.1" --dhcp-option=option:dns-server,"$NET.1" \
      --dhcp-leasefile="$STATE/gw.leases" --pid-file= --log-dhcp --log-facility=- \
      >"$logdir/gw-dnsmasq.log" 2>&1 &
    extra=(--no-dhcp)
  fi
  nsx "$n" python3 "$SIM" "${ROLE[$n]}" --profile "$profile" --iface eth0 \
    --ip "$NET.${IP[$n]}" --ready "$STATE/$n.ready" "${extra[@]}" >"$logdir/$n.log" 2>&1 &
}

wait_ready() {
  local n
  for n in "$@"; do
    for _ in $(seq 1 50); do
      [ -s "$STATE/$n.ready" ] && break
      sleep 0.1
    done
    [ -s "$STATE/$n.ready" ] || { log "服务 $n 启动失败："; cat "$LOGDIR/$n.log" >&2 || true; return 1; }
  done
}

setup_lan() {
  local profile="$1" logdir="$2"
  teardown
  rm -f "$STATE"/*.ready
  log "搭建模拟家庭网络（$profile）"
  ip netns add "$(ns sw)"
  nsx sw ip link set lo up
  nsx sw ip link add br0 type bridge
  # 关闭组播侦听：实验室里没有 IGMP 查询器，保证 mDNS/SSDP 组播被泛洪到所有端口。
  nsx sw ip link set br0 type bridge mcast_snooping 0
  nsx sw ip link set br0 up

  local hosts="gw pc cam tv iot"
  [ "$profile" = dirty ] && hosts="$hosts rogue"
  for n in $hosts; do add_host "$n"; done

  mkdir -p "/etc/netns/$(ns pc)"
  printf 'nameserver %s.1\n' "$NET" >"/etc/netns/$(ns pc)/resolv.conf"

  if [ "$profile" = dirty ]; then
    # 路由器透明劫持 DNS：发往任意地址的 UDP/53 都被改写到路由器自己的 DNS。
    nsx gw iptables -t nat -A PREROUTING -i eth0 -p udp --dport 53 \
      -j DNAT --to-destination "$NET.1:53"
  fi

  local svc="gw cam tv iot"
  [ "$profile" = dirty ] && svc="$svc rogue"
  for n in $svc; do start_service "$n" "$profile" "$logdir"; done
  wait_ready $svc
  # 等 IPv6 DAD 等链路初始化完成
  sleep 1
}

add_new_device() {
  local logdir="$1"
  log "加入一台新设备 $NET.${IP[new]}（${MAC[new]}）"
  add_host new
  start_service new clean "$logdir"
  wait_ready new
  sleep 0.5
}

run_scan() {
  local tag="$1" datadir="$2" dir="$3"
  log "在 pc 命名空间运行 hng 体检：$tag（约 1–2 分钟）"
  local t0=$SECONDS
  # 放到后台再 wait：这样 Ctrl-C / SIGTERM 能立即触发清理，而不用等体检结束。
  nsx pc timeout 900 "$HNG" scan --yes-this-is-my-network --no-internet \
      --json "$dir/$tag.json" --html "$dir/$tag.html" --data-dir "$datadir" \
      >"$dir/$tag.txt" 2>"$dir/$tag.progress.log" &
  if ! wait $!; then
    log "hng 运行失败：$tag"
    cat "$dir/$tag.progress.log" >&2
    return 1
  fi
  log "体检完成：$tag，用时 $((SECONDS - t0)) 秒"
}

RESULTS=()
record() { RESULTS+=("$1"); }

scenario_dirty() {
  local dir="$OUT/dirty"; rm -rf "$dir"; mkdir -p "$dir"
  setup_lan dirty "$dir"
  local dd="$STATE/data-dirty"
  if run_scan scan "$dd" "$dir" && python3 "$ASSERT" dirty "$dir/scan.json"; then
    record "PASS dirty"
  else
    record "FAIL dirty"
  fi
  teardown
}

scenario_clean() {
  local dir="$OUT/clean"; rm -rf "$dir"; mkdir -p "$dir"
  setup_lan clean "$dir"
  local dd="$STATE/data-clean"
  if run_scan scan1 "$dd" "$dir" && python3 "$ASSERT" clean "$dir/scan1.json" --first-scan; then
    record "PASS clean"
  else
    record "FAIL clean"
  fi
  # 陌生设备提醒：同一个数据目录再体检一次，期间加入一台新设备。
  add_new_device "$dir"
  if run_scan scan2-newdev "$dd" "$dir" && \
     python3 "$ASSERT" clean "$dir/scan2-newdev.json" --expect-new "$NET.${IP[new]}"; then
    record "PASS clean+new-device"
  else
    record "FAIL clean+new-device"
  fi
  teardown
}

main() {
  local what="${1:-all}"
  [ "$(id -u)" = 0 ] || { echo "需要 root 权限（创建网络命名空间）" >&2; exit 2; }
  case "$what" in dirty|clean|all) ;; *) echo "用法：$0 [dirty|clean|all]" >&2; exit 2;; esac
  if [ ! -x "$HNG" ]; then
    log "编译 hng"
    (cd "$ROOT" && cargo build -q -p hng-cli)
  fi
  mkdir -p "$OUT"
  case "$what" in
    dirty) scenario_dirty ;;
    clean) scenario_clean ;;
    all) scenario_dirty; scenario_clean ;;
  esac
  echo
  echo "================ testlab 结果 ================"
  local fail=0 r
  for r in "${RESULTS[@]}"; do
    echo "$r"
    [[ "$r" == FAIL* ]] && fail=1
  done
  echo "报告与日志：$OUT"
  [ $fail = 0 ] && echo "ALL PASSED" || echo "SOME FAILED"
  return $fail
}

# 被 run_more.sh 等脚本 source 时只提供函数，不执行。
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
