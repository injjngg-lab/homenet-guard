#!/usr/bin/env bash
# HomeNet Guard 一键修复实验室（与 run.sh / run_router.sh 相互独立）。
#
# 拓扑（192.168.61.0/24）：
#   hngf-gw   .1   路由器：router_mocks.py（小米 MiWiFi 登录协议，WAN DNS 为可疑地址）+ 正常 DNS；
#                  另在 lo 上挂 223.5.5.5 / 119.29.29.29，模拟“可信公共 DNS”（电脑默认路由经过它）
#   hngf-dns  .53  冒充 DNS 的局域网设备：任何名字（包括不存在的）都解析到自己
#   hngf-pc   .10  电脑：/etc/resolv.conf 指向 .53 → DNS-001 黄、DNS-002 黄
#
# 本机 DNS 的修改通过 PATH 里的假 resolvectl（testlab/sim/fakebin/）完成：它改写命名空间自己的
# /etc/resolv.conf（ip netns exec 挂载的 /etc/netns/hngf-pc/resolv.conf），并拒绝在其他命名空间运行。
# hng 本身是真实二进制，走的是真实的 Linux/resolvectl 代码路径（快照 → 修改 → 自检 → 回滚）。
#
#   sudo testlab/run_fix.sh [local|trusted|failure|refuse|router|all]   （默认 all）
#     local    改回自动获取：配置改变、DNS-001/002 变绿；一键回滚恢复原配置
#     trusted  改为可信 DNS（223.5.5.5/119.29.29.29）：配置改变；回滚恢复
#     failure  故障注入：可信 DNS 不可达 → 修改后自检失败 → 立即还原并停止，配置不变
#     refuse   不确认 / 不确认“尚未真机验证” → 不做任何修改
#     router   路由器修复项：参考实现没有写接口 → 标为不支持、拒绝执行，mock 收不到任何写请求
#
# 环境变量：HNG=<hng 路径>（默认 target/debug/hng，不存在时自动 cargo build）
set -euo pipefail

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$LAB")"
HNG="${HNG:-$ROOT/target/debug/hng}"
OUT="$LAB/out/fix"
MOCK="$LAB/sim/router_mocks.py"
DNSSIM="$LAB/sim/fix_dns.py"
FAKEBIN="$LAB/sim/fakebin"
P="hngf"
NET="192.168.61"
STATE="$(mktemp -d /tmp/hng-fix.XXXXXX)"
RESOLV="/etc/netns/$P-pc/resolv.conf"

log() { printf '\033[1;36m[fix-lab]\033[0m %s\n' "$*" >&2; }
ns() { echo "$P-$1"; }
nsx() { local n="$1"; shift; ip netns exec "$(ns "$n")" "$@"; }

teardown() {
  for n in sw gw pc dns; do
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

declare -A IP=([gw]=1 [pc]=10 [dns]=53)
# 网关用中性 OUI（瑞昱），品牌只由 mock 的网页指纹决定（同 run_router.sh）。
declare -A MAC=([gw]=00:e0:4c:61:00:01 [pc]=00:13:ce:61:00:10 [dns]=00:e0:4c:61:00:53)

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

wait_ready() {
  local f="$1" what="$2"
  for _ in $(seq 1 50); do [ -s "$f" ] && return 0; sleep 0.1; done
  log "$what 启动失败"; return 1
}

# 网关上的 DNS：正常模式绑定 .1 和两个“可信公共 DNS”；故障模式只绑定 .1（可信 DNS 不可达）。
start_gw_dns() {
  local mode="$1" bind="$NET.1,223.5.5.5,119.29.29.29"
  [ "$mode" = broken ] && bind="$NET.1"
  local pid; pid="$(cat "$STATE/gwdns.pid" 2>/dev/null || true)"
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  fi
  rm -f "$STATE/gwdns.ready"
  # 直接用 ip netns exec（它 exec 成 python），$! 才是 DNS 进程本身，之后才能精确地停掉它。
  ip netns exec "$(ns gw)" python3 -I "$DNSSIM" normal --bind "$bind" --answer "$NET.1" \
    --ready "$STATE/gwdns.ready" >>"$OUT/gw-dns.log" 2>&1 &
  echo $! >"$STATE/gwdns.pid"
  wait_ready "$STATE/gwdns.ready" "网关 DNS"
}

setup_lan() {
  teardown
  ip netns add "$(ns sw)"
  nsx sw ip link set lo up
  nsx sw ip link add br0 type bridge
  nsx sw ip link set br0 type bridge mcast_snooping 0
  nsx sw ip link set br0 up
  add_host gw
  add_host dns
  add_host pc
  nsx gw ip addr add 223.5.5.5/32 dev lo
  nsx gw ip addr add 119.29.29.29/32 dev lo
  mkdir -p "/etc/netns/$(ns pc)"
  printf 'nameserver %s.53\n' "$NET" >"$RESOLV"

  : >"$OUT/router-audit.log"
  nsx gw python3 -I "$MOCK" xiaomi --ip "$NET.1" --admin-password admin \
    --audit "$OUT/router-audit.log" --ready "$STATE/gw.ready" >"$OUT/router-mock.log" 2>&1 &
  wait_ready "$STATE/gw.ready" "路由器 mock"
  start_gw_dns normal
  nsx dns python3 -I "$DNSSIM" hijack --bind "$NET.53" --answer "$NET.53" \
    --ready "$STATE/dns.ready" >"$OUT/rogue-dns.log" 2>&1 &
  wait_ready "$STATE/dns.ready" "冒充 DNS"
  sleep 0.5
}

# 在电脑命名空间里运行 hng（PATH 最前面是假的 resolvectl/nmcli）。
hng_pc() {
  nsx pc env PATH="$FAKEBIN:$PATH" FAKE_NETNS="$(ns pc)" FAKE_LOG="$OUT/fakebin.log" \
    HNG_FAKE_DHCP_DNS="$NET.1" timeout 300 "$HNG" "$@"
}

RESULTS=()
pass() { RESULTS+=("PASS $1"); log "PASS $1"; }
fail() { RESULTS+=("FAIL $1"); log "FAIL $1"; }

# 断言修复结果 JSON：python 表达式，变量 r 为结果对象。
check_json() {
  local file="$1" desc="$2" expr="$3"
  if python3 -I - "$file" "$expr" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
ok = eval(sys.argv[2], {"r": r, "any": any, "all": all, "len": len})
sys.exit(0 if ok else 1)
PY
  then echo "  ok   $desc"; return 0; else echo "  FAIL $desc"; echo "       $(cat "$file" | head -c 1500)"; return 1; fi
}

resolv_is() { [ "$(grep -E '^nameserver' "$RESOLV" | awk '{print $2}' | xargs)" = "$1" ]; }
show_resolv() { echo "  resolv.conf: $(grep -E '^nameserver' "$RESOLV" | awk '{print $2}' | xargs)"; }

ORIG="$NET.53"

scan() {
  log "体检（脏网络：DNS 指向局域网里的冒充者；路由器 WAN DNS 可疑）"
  hng_pc scan --yes-this-is-my-network --no-internet --try-default-router-password \
    --json "$OUT/before.json" --data-dir "$STATE/data" >"$OUT/scan.txt" 2>"$OUT/scan.err" \
    || { cat "$OUT/scan.err" >&2; return 1; }
  hng_pc fix --report "$OUT/before.json" --list >"$OUT/list.txt" 2>&1
  python3 -I - "$OUT/before.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
sev = {f["rule_id"]: f["severity"] for f in r["findings"]}
fx = {f["rule_id"]: f.get("fix_action", {}).get("id") for f in r["findings"] if f.get("fix_action")}
print("  体检结论：DNS-001=%s DNS-002=%s RT-DNS=%s GW-LOGIN=%s" % (sev.get("DNS-001"), sev.get("DNS-002"), sev.get("RT-DNS"), sev.get("GW-LOGIN")))
print("  报告里挂上的一键修复：%s" % fx)
assert sev.get("DNS-001") == "yellow" and sev.get("DNS-002") == "yellow" and sev.get("RT-DNS") == "yellow", "前置条件不满足"
assert fx.get("DNS-001") == "local-dns-auto" and fx.get("DNS-002") == "local-dns-trusted", fx
assert "RT-DNS" not in fx, "不支持的路由器修复不应挂到结论上"
PY
}

t_local() {
  log "场景 local：改回自动获取 → 回滚"
  local ok=1
  printf 'y\ny\n' | hng_pc fix --report "$OUT/before.json" --apply local-dns-auto --no-internet \
    --data-dir "$STATE/data" --json-out "$OUT/local.json" >"$OUT/local.txt" 2>&1 || { cat "$OUT/local.txt"; ok=0; }
  sed 's/^/  | /' "$OUT/local.txt"
  show_resolv
  resolv_is "$NET.1" && echo "  ok   本机 DNS 已改为 DHCP 下发的 $NET.1" || { echo "  FAIL 配置未改变"; ok=0; }
  check_json "$OUT/local.json" "该项状态 applied" 'r["items"][0]["status"] == "applied" and not r["stopped"]' || ok=0
  check_json "$OUT/local.json" "修复前 DNS-001、DNS-002 为黄" 'any(f["rule_id"]=="DNS-001" and f["severity"]=="yellow" for f in r["before"]) and any(f["rule_id"]=="DNS-002" and f["severity"]=="yellow" for f in r["before"])' || ok=0
  check_json "$OUT/local.json" "复查后 DNS-001、DNS-002 变绿" 'any(f["rule_id"]=="DNS-001" and f["severity"]=="green" for f in r["after"]) and any(f["rule_id"]=="DNS-002" and f["severity"]=="green" for f in r["after"])' || ok=0
  local bid; bid="$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["backup_id"])' "$OUT/local.json")"
  hng_pc fix --rollback "$bid" --no-internet --data-dir "$STATE/data" --json-out "$OUT/local-rb.json" >"$OUT/local-rb.txt" 2>&1 || { cat "$OUT/local-rb.txt"; ok=0; }
  sed 's/^/  | /' "$OUT/local-rb.txt"
  show_resolv
  resolv_is "$ORIG" && echo "  ok   回滚后恢复原配置 $ORIG" || { echo "  FAIL 回滚没有恢复原配置"; ok=0; }
  check_json "$OUT/local-rb.json" "回滚项 rolled_back 且网络自检正常" 'r["items"][0]["status"] == "rolled_back" and r["network_ok"]' || ok=0
  if ls "$STATE/data"/fixbackup-*.bin >/dev/null 2>&1 && ! grep -q "$ORIG" "$STATE"/data/fixbackup-*.bin; then
    echo "  ok   备份文件已加密（明文中找不到原 DNS 地址）"
  else echo "  FAIL 备份文件缺失或未加密"; ok=0; fi
  [ $ok = 1 ] && pass local || fail local
}

t_trusted() {
  log "场景 trusted：改为可信公共 DNS → 回滚"
  local ok=1
  printf 'y\ny\n' | hng_pc fix --report "$OUT/before.json" --apply local-dns-trusted --no-internet \
    --data-dir "$STATE/data" --json-out "$OUT/trusted.json" >"$OUT/trusted.txt" 2>&1 || { cat "$OUT/trusted.txt"; ok=0; }
  sed 's/^/  | /' "$OUT/trusted.txt"
  show_resolv
  resolv_is "223.5.5.5 119.29.29.29" && echo "  ok   本机 DNS 已改为 223.5.5.5 119.29.29.29" || { echo "  FAIL 配置未改变"; ok=0; }
  check_json "$OUT/trusted.json" "该项状态 applied，复查 DNS-002 变绿" 'r["items"][0]["status"] == "applied" and any(f["rule_id"]=="DNS-002" and f["severity"]=="green" for f in r["after"])' || ok=0
  local bid; bid="$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["backup_id"])' "$OUT/trusted.json")"
  hng_pc fix --rollback "$bid" --no-internet --data-dir "$STATE/data" >"$OUT/trusted-rb.txt" 2>&1 || { cat "$OUT/trusted-rb.txt"; ok=0; }
  show_resolv
  resolv_is "$ORIG" && echo "  ok   回滚后恢复原配置" || { echo "  FAIL 回滚没有恢复原配置"; ok=0; }
  [ $ok = 1 ] && pass trusted || fail trusted
}

t_failure() {
  log "场景 failure：故障注入——修改后可信 DNS 不可达 → 必须立即还原并停止"
  local ok=1
  start_gw_dns broken
  printf 'y\ny\n' | hng_pc fix --report "$OUT/before.json" --apply local-dns-trusted --no-internet \
    --data-dir "$STATE/data" --json-out "$OUT/failure.json" >"$OUT/failure.txt" 2>&1 || { cat "$OUT/failure.txt"; ok=0; }
  sed 's/^/  | /' "$OUT/failure.txt"
  show_resolv
  resolv_is "$ORIG" && echo "  ok   配置已自动还原为 $ORIG" || { echo "  FAIL 没有自动还原"; ok=0; }
  check_json "$OUT/failure.json" "该项状态 rolled_back、stopped=true、没有复查结果" 'r["items"][0]["status"] == "rolled_back" and r["stopped"] and r["after"] == []' || ok=0
  grep -q "resolvectl dns eth0 223.5.5.5 119.29.29.29" "$OUT/fakebin.log" && grep -q "resolvectl dns eth0 $ORIG" "$OUT/fakebin.log" \
    && echo "  ok   命令序列：修改 → 还原" || { echo "  FAIL 命令序列不对"; ok=0; }
  start_gw_dns normal
  [ $ok = 1 ] && pass failure || fail failure
}

t_refuse() {
  log "场景 refuse：不确认 / 不确认风险 → 不做任何修改"
  local ok=1 before; before="$(wc -l <"$OUT/fakebin.log" 2>/dev/null || echo 0)"
  if printf 'n\n' | hng_pc fix --report "$OUT/before.json" --apply local-dns-auto --no-internet \
      --data-dir "$STATE/data" >"$OUT/refuse1.txt" 2>&1; then echo "  FAIL 未确认却返回成功"; ok=0; fi
  grep -q "没有确认任何修复项" "$OUT/refuse1.txt" && echo "  ok   未确认该项 → 拒绝" || { cat "$OUT/refuse1.txt"; ok=0; }
  if printf 'y\nn\n' | hng_pc fix --report "$OUT/before.json" --apply local-dns-auto --no-internet \
      --data-dir "$STATE/data" >"$OUT/refuse2.txt" 2>&1; then echo "  FAIL 未确认风险却返回成功"; ok=0; fi
  grep -q "未确认风险" "$OUT/refuse2.txt" && echo "  ok   未确认“尚未真机验证”的风险 → 拒绝" || { cat "$OUT/refuse2.txt"; ok=0; }
  if hng_pc fix --report "$OUT/before.json" --apply rm-everything --data-dir "$STATE/data" \
      >"$OUT/refuse3.txt" 2>&1 </dev/null; then ok=0; fi
  grep -q "不在这份报告的修复计划里" "$OUT/refuse3.txt" && echo "  ok   计划外的项 → 拒绝" || { cat "$OUT/refuse3.txt"; ok=0; }
  resolv_is "$ORIG" && echo "  ok   配置未变" || { echo "  FAIL 配置被改了"; ok=0; }
  [ "$(wc -l <"$OUT/fakebin.log" 2>/dev/null || echo 0)" = "$before" ] && echo "  ok   没有调用任何修改命令" || { echo "  FAIL 调用了修改命令"; ok=0; }
  [ $ok = 1 ] && pass refuse || fail refuse
}

t_router() {
  log "场景 router：路由器修复项（参考实现没有写接口）→ 不支持、拒绝执行、无写请求"
  local ok=1
  sed 's/^/  | /' "$OUT/list.txt" | grep -A5 "router-dns" || true
  grep -q "\[router-dns\]" "$OUT/list.txt" && grep -q "不支持自动修复" "$OUT/list.txt" \
    && echo "  ok   --list 显示 router-dns 且标为不支持（回退教程）" || { echo "  FAIL --list 输出不对"; ok=0; }
  if hng_pc fix --report "$OUT/before.json" --apply router-dns --data-dir "$STATE/data" \
      >"$OUT/router.txt" 2>&1 </dev/null; then echo "  FAIL 不支持的项却返回成功"; ok=0; fi
  sed 's/^/  | /' "$OUT/router.txt"
  grep -q "暂不支持自动修复" "$OUT/router.txt" && echo "  ok   执行被拒绝" || ok=0
  [ ! -s "$OUT/router-audit.log" ] && echo "  ok   路由器 mock 没有收到任何写请求" || { echo "  FAIL mock 收到写请求："; cat "$OUT/router-audit.log"; ok=0; }
  [ $ok = 1 ] && pass router || fail router
}

main() {
  local what="${1:-all}"
  [ "$(id -u)" = 0 ] || { echo "需要 root 权限（创建网络命名空间）" >&2; exit 2; }
  if [ ! -x "$HNG" ]; then log "编译 hng"; (cd "$ROOT" && cargo build -q -p hng-cli); fi
  rm -rf "$OUT"; mkdir -p "$OUT"
  setup_lan
  scan || { fail scan; what=none; }
  case "$what" in
    all) t_local; t_trusted; t_failure; t_refuse; t_router ;;
    local) t_local ;;
    trusted) t_trusted ;;
    failure) t_failure ;;
    refuse) t_refuse ;;
    router) t_router ;;
    none) ;;
    *) echo "未知场景：$what" >&2; exit 2 ;;
  esac
  echo; echo "============ 一键修复实验室结果 ============"
  local fail=0 r
  for r in "${RESULTS[@]}"; do echo "$r"; [[ "$r" == FAIL* ]] && fail=1; done
  echo "报告与日志：$OUT"
  [ $fail = 0 ] && echo "ALL PASSED" || echo "SOME FAILED"
  return $fail
}

main "$@"
