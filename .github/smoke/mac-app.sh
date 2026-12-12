#!/usr/bin/env bash
# macOS 桌面版冒烟测试：检查 .app / .dmg，挂载 dmg，启动程序 ≥15 秒并截屏。
#   mac-app.sh <bundle 目录> <截图输出目录>
set -uo pipefail
BUNDLE="$1"
SHOTS="$2"
mkdir -p "$SHOTS"
S="${GITHUB_STEP_SUMMARY:-/dev/null}"
fails=0
R="${RUNNER_TEMP:-/tmp}/smoke-report.md"
say() { echo "$*"; echo "$*" >>"$S"; echo "$*" >>"$R"; }
pass() { say "- PASS: $*"; }
fail() { say "- **FAIL**: $*"; echo "::error title=macOS app::$*"; fails=$((fails + 1)); }
check() { if eval "$1"; then pass "$2"; else fail "$2"; fi; }

say ""
say "### macOS bundle"
say ""
APP="$(find "$BUNDLE/macos" -maxdepth 1 -name '*.app' | head -1)"
DMG="$(find "$BUNDLE/dmg" -maxdepth 1 -name '*.dmg' | head -1)"
check '[ -d "$APP" ]' ".app built: $APP"
check '[ -f "$DMG" ]' ".dmg built: $DMG ($(du -h "$DMG" 2>/dev/null | cut -f1))"
PLIST="$APP/Contents/Info.plist"
EXE_NAME="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$PLIST" 2>/dev/null)"
say "- CFBundleExecutable=$EXE_NAME CFBundleIdentifier=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$PLIST" 2>/dev/null) LSMinimumSystemVersion=$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$PLIST" 2>/dev/null)"
BIN="$APP/Contents/MacOS/$EXE_NAME"
check '[ -x "$BIN" ]' "app executable present: $BIN"
say "- $(file "$BIN" | sed 's/.*: //')"
say "- codesign: $(codesign -dv "$APP" 2>&1 | grep -E 'Signature|Authority|flags' | tr '\n' ' ')"
# 未公证的程序会被 Gatekeeper 拒绝（预期），但签名本身必须完整：只有“链接器签名”、资源未封存的包，
# 从网上下载后会被报告为“已损坏，无法打开”，右键“打开”也绕不过去。
V="$(codesign --verify --deep --strict --verbose=2 "$APP" 2>&1)"
check 'codesign --verify --deep --strict "$APP" >/dev/null 2>&1' "bundle signature is valid (codesign --verify --deep --strict): $(echo "$V" | tr '\n' ' ')"
say "- Gatekeeper (spctl): $(spctl -a -vv "$APP" 2>&1 | tr '\n' ' ') (rejection expected: not notarized)"

# dmg 可以挂载，里面有 .app 和“应用程序”快捷方式
MNT="$(mktemp -d)"
if hdiutil attach -nobrowse -readonly -mountpoint "$MNT" "$DMG" >/dev/null; then
  pass "dmg mounts"
  say "- dmg contents: $(ls "$MNT" | tr '\n' ',' )"
  check '[ -d "$MNT/$(basename "$APP")" ]' "dmg contains $(basename "$APP")"
  check '[ -L "$MNT/Applications" ]' "dmg contains an Applications link"
  hdiutil detach "$MNT" >/dev/null || hdiutil detach -force "$MNT" >/dev/null
else
  fail "hdiutil attach failed"
fi

say ""
say "### macOS app launch"
say ""
"$BIN" >"$SHOTS/app-stdout.log" 2>&1 &
PID=$!
sleep 15
if kill -0 "$PID" 2>/dev/null; then
  pass "app process alive after 15 s (pid $PID)"
  say "- RSS: $(ps -o rss= -p "$PID" | awk '{printf "%d MB", $1/1024}')"
  L="$(lsof -nP -a -p "$PID" -iTCP -sTCP:LISTEN 2>/dev/null | tail -n +2)"
  check '[ -z "$L" ]' "app does not listen on any TCP port"
  W="$(osascript -e 'tell application "System Events" to get name of every window of (every process whose unix id is '"$PID"')' 2>&1)"
  say "- window names (System Events): $W"
  if screencapture -x "$SHOTS/macos-app.png" 2>/dev/null && [ -s "$SHOTS/macos-app.png" ]; then
    pass "screenshot saved ($(wc -c <"$SHOTS/macos-app.png") bytes)"
  else
    say "- NOTE: screencapture failed (no screen-recording permission on runner)"
  fi
  kill "$PID"; sleep 1; kill -9 "$PID" 2>/dev/null
else
  wait "$PID"; rc=$?
  fail "app exited within 15 s (exit $rc)"
  say '```'; say "$(tail -50 "$SHOTS/app-stdout.log")"; say '```'
fi
say ""
[ $fails = 0 ] && say "**all checks passed**" || say "**$fails failure(s)**"
exit $fails
