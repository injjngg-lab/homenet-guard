#!/usr/bin/env bash
# HomeNet Guard 登录检测实验室（与 run.sh 相互独立）。
#
# 搭一个最小的两节点局域网（192.168.60.0/24：网关 .1 + 电脑 .10），网关上运行
# testlab/sim/router_mocks.py 模拟某品牌路由器/光猫的登录协议，然后在电脑命名空间里用真实的
# hng 二进制带凭据做登录检测，检查 JSON 报告里的 GW-LOGIN 与 RT-* 结论。
#
#   sudo testlab/run_router.sh [xiaomi|tplink|zte|huawei|fiberhome|all]   （默认 all）
#
# 环境变量：HNG=<hng 路径>（默认 target/debug/hng，不存在时自动 cargo build）
set -euo pipefail

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$LAB")"
HNG="${HNG:-$ROOT/target/debug/hng}"
OUT="$LAB/out/router"
MOCK="$LAB/sim/router_mocks.py"
P="hngr"
NET="192.168.60"
STATE="$(mktemp -d /tmp/hng-router.XXXXXX)"

log() { printf '\033[1;35m[router-lab]\033[0m %s\n' "$*" >&2; }
ns() { echo "$P-$1"; }
nsx() { local n="$1"; shift; ip netns exec "$(ns "$n")" "$@"; }

teardown() {
  for n in sw gw pc; do
    local name; name="$(ns "$n")"
    if ip netns list | awk '{print $1}' | grep -qx "$name"; then
      local pids; pids="$(ip netns pids "$name" 2>/dev/null || true)"
      [ -n "$pids" ] && { kill $pids 2>/dev/null || true; sleep 0.2; kill -9 $(ip netns pids "$name" 2>/dev/null) 2>/dev/null || true; }
      ip netns del "$name" 2>/dev/null || true
    fi
  done
  rm -rf "/etc/netns/$(ns pc)"
}
cleanup() { local rc=$?; teardown; rm -rf "$STATE"; exit $rc; }
trap cleanup EXIT
trap 'exit 130' INT TERM

declare -A IP=([gw]=1 [pc]=10)
# 网关用中性 OUI（瑞昱 00:E0:4C，不含任何路由器品牌关键字），确保品牌仅由 mock 的
# HTTP 标题/Server 决定，避免 MAC 厂商干扰指纹。
declare -A MAC=([gw]=00:e0:4c:60:00:01 [pc]=00:13:ce:60:00:10)

add_host() {
  local n="$1" name; name="$(ns "$1")"
  ip netns add "$name"
  ip link add "v-$n" netns "$(ns sw)" type veth peer name eth0 netns "$name"
  nsx sw ip link set "v-$n" master br0 up
  nsx "$n" ip link set lo up
  nsx "$n" ip link set eth0 address "${MAC[$n]}"
  nsx "$n" ip addr add "$NET.${IP[$n]}/24" dev eth0
  nsx "$n" ip link set eth0 up
  [ "$n" != gw ] && nsx "$n" ip route add default via "$NET.1" || true
}

setup_lan() {
  teardown
  ip netns add "$(ns sw)"
  nsx sw ip link set lo up
  nsx sw ip link add br0 type bridge
  nsx sw ip link set br0 type bridge mcast_snooping 0
  nsx sw ip link set br0 up
  add_host gw
  add_host pc
  mkdir -p "/etc/netns/$(ns pc)"
  printf 'nameserver %s.1\n' "$NET" >"/etc/netns/$(ns pc)/resolv.conf"
}

RESULTS=()
record() { RESULTS+=("$1"); }

# 断言 JSON 报告里存在/不存在某条 rule_id（可选 severity）。
assert_py() {
  python3 -I - "$@" <<'PY'
import json, sys
report = sys.argv[1]
checks = sys.argv[2:]  # 形如 RULE=severity 或 !RULE（不应出现）
rep = json.load(open(report))
finds = rep["findings"]
ok = True
for c in checks:
    if c.startswith("!"):
        rule = c[1:]
        hit = [f for f in finds if f["rule_id"] == rule]
        if hit:
            print(f"  FAIL 不应出现 {rule}（实际 {[f['severity'] for f in hit]}）"); ok = False
        else:
            print(f"  ok   无 {rule}")
        continue
    rule, _, sev = c.partition("=")
    hit = [f for f in finds if f["rule_id"] == rule and (not sev or f["severity"] == sev)]
    if hit:
        print(f"  ok   {rule}={sev or '*'}  «{hit[0]['title']}»")
    else:
        got = [f'{f["rule_id"]}={f["severity"]}' for f in finds if f["rule_id"] == rule]
        print(f"  FAIL 缺少 {rule}={sev or '*'}（实际 {got or '无此规则'}）"); ok = False
sys.exit(0 if ok else 1)
PY
}

run_brand() {
  local brand="$1"; shift
  local dir="$OUT/$brand"; rm -rf "$dir"; mkdir -p "$dir"
  setup_lan
  rm -f "$STATE/gw.ready"
  nsx gw python3 "$MOCK" "$brand" --ip "$NET.1" --admin-password admin \
    --ready "$STATE/gw.ready" >"$dir/mock.log" 2>&1 &
  for _ in $(seq 1 50); do [ -s "$STATE/gw.ready" ] && break; sleep 0.1; done
  [ -s "$STATE/gw.ready" ] || { log "$brand mock 启动失败"; cat "$dir/mock.log" >&2; record "FAIL $brand (mock)"; return; }
  sleep 0.5
  log "运行 hng 登录检测：$brand"
  if ! nsx pc timeout 300 "$HNG" scan --yes-this-is-my-network --no-internet \
        --try-default-router-password \
        --json "$dir/scan.json" --data-dir "$STATE/data-$brand" \
        >"$dir/scan.txt" 2>"$dir/scan.err"; then
    log "$brand hng 运行失败"; cat "$dir/scan.err" >&2; record "FAIL $brand (hng)"; teardown; return
  fi
  log "断言 $brand 结论："
  if assert_py "$dir/scan.json" "$@"; then record "PASS $brand"; else record "FAIL $brand (assert)"; fi
  teardown
}

main() {
  local what="${1:-all}"
  [ "$(id -u)" = 0 ] || { echo "需要 root 权限（创建网络命名空间）" >&2; exit 2; }
  if [ ! -x "$HNG" ]; then log "编译 hng"; (cd "$ROOT" && cargo build -q -p hng-cli); fi
  mkdir -p "$OUT"

  local brands="$what"
  [ "$what" = all ] && brands="xiaomi tplink zte huawei fiberhome"
  for b in $brands; do
    case "$b" in
      # 小米：登录成功读到配置 → GW-LOGIN 绿；默认口令 → RT-PW 黄；可疑 DNS → RT-DNS 黄
      xiaomi) run_brand xiaomi "GW-LOGIN=green" "RT-PW=yellow" "RT-DNS=yellow" ;;
      # TP-Link：同上（读到型号与 DNS）
      tplink) run_brand tplink "GW-LOGIN=green" "RT-PW=yellow" "RT-DNS=yellow" ;;
      # 中兴光猫：登录成功但配置读取未适配 → GW-LOGIN 绿；默认口令 → RT-PW 黄
      zte)    run_brand zte    "GW-LOGIN=green" "RT-PW=yellow" ;;
      # 华为/烽火：仅指纹 → GW-LOGIN 灰，且不应出现 RT-PW
      huawei) run_brand huawei "GW-LOGIN=gray" "!RT-PW" ;;
      fiberhome) run_brand fiberhome "GW-LOGIN=gray" "!RT-PW" ;;
      *) echo "未知品牌：$b" >&2; exit 2 ;;
    esac
  done

  echo; echo "============ 登录检测实验室结果 ============"
  local fail=0 r
  for r in "${RESULTS[@]}"; do echo "$r"; [[ "$r" == FAIL* ]] && fail=1; done
  echo "报告与日志：$OUT"
  [ $fail = 0 ] && echo "ALL PASSED" || echo "SOME FAILED"
  return $fail
}

main "$@"
