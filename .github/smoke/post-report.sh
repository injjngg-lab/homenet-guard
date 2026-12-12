#!/usr/bin/env bash
# 把 $RUNNER_TEMP/smoke-report.md 发布成一个 check run（名称：$1），便于通过 API 直接读取完整结果。
#   GH_TOKEN=... post-report.sh "smoke report: windows"
set -uo pipefail
NAME="$1"
F="${RUNNER_TEMP}/smoke-report.md"
[ -f "$F" ] || echo "(no report written)" >"$F"
PY="$(command -v python3 || command -v python)"
"$PY" - "$NAME" "$F" >"$RUNNER_TEMP/check-run.json" <<'EOF'
import json, os, sys
name, path = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8", errors="replace").read()
fails = text.count("**FAIL**")
lim = 65000
print(json.dumps({
    "name": name,
    "head_sha": os.environ["GITHUB_SHA"],
    "status": "completed",
    "conclusion": "failure" if fails else "success",
    "output": {
        "title": f"{fails} failed check(s)" if fails else "all checks passed",
        "summary": text[:lim],
        "text": text[lim:2 * lim] or "(end)",
    },
}))
EOF
gh api "repos/${GITHUB_REPOSITORY}/check-runs" --method POST --input "$RUNNER_TEMP/check-run.json" --jq '.html_url'
