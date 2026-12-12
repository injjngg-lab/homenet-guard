#!/usr/bin/env bash
# 依次运行全部模糊测试目标。用法：fuzz/scripts/run_all.sh [每个目标的秒数，默认 60] [目标名...]
# 任一目标发现崩溃/超时/内存超限即以非零状态退出，崩溃输入保存在 fuzz/artifacts/<目标>/。
set -euo pipefail
cd "$(dirname "$0")/.."
SECS="${1:-60}"
shift || true
TARGETS=("$@")
if [ ${#TARGETS[@]} -eq 0 ]; then
  mapfile -t TARGETS < <(cargo +nightly fuzz list)
fi

# 每个目标的最大输入长度与字典（与真实上限同量级：描述文件 128 KB、UDP 报文 9 KB 等）。
max_len() {
  case "$1" in
    http_response | upnp_xml | cookie_jar) echo 65536 ;;
    router_json | http_progress) echo 16384 ;;
    mdns_packet) echo 9000 ;;
    dhcp_offer) echo 1500 ;;
    nbstat) echo 1024 ;;
    wifi_ies) echo 2048 ;;
    dns_answer | banner | fwvuln) echo 4096 ;;
    *) echo 8192 ;;
  esac
}
dict() {
  case "$1" in
    http_response | http_progress | cookie_jar) echo dict/http.dict ;;
    upnp_xml | ssdp_response) echo dict/xml.dict ;;
    router_json | router_rules | router_fingerprint | fwvuln) echo dict/router.dict ;;
    *) echo "" ;;
  esac
}

python3 -I scripts/gen_seeds.py corpus >/dev/null
# 预编译的 cargo-fuzz 可能是 musl 版，会默认用 musl 目标；这里显式指定。
cargo +nightly fuzz build -s none --debug-assertions --target x86_64-unknown-linux-gnu

status=0
for t in "${TARGETS[@]}"; do
  d="$(dict "$t")"
  mkdir -p "corpus/$t" "artifacts/$t"
  echo "== $t (${SECS}s)"
  if ! "target/x86_64-unknown-linux-gnu/release/$t" \
      -rss_limit_mb=2048 -timeout=5 -max_total_time="$SECS" -print_final_stats=1 \
      -max_len="$(max_len "$t")" ${d:+-dict=$d} \
      -artifact_prefix="artifacts/$t/" "corpus/$t" 2>&1 | tail -n 25; then
    status=1
  fi
  if [ -n "$(ls -A "artifacts/$t")" ]; then
    echo "!! $t 发现问题：$(ls "artifacts/$t")"
    status=1
  fi
done
exit $status
