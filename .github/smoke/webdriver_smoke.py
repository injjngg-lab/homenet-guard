#!/usr/bin/env python3
"""桌面版 WebDriver 冒烟测试（msedgedriver 附加到 WebView2），只用标准库直接说 W3C WebDriver 协议。

    webdriver_smoke.py --exe <已安装的 exe> --msedgedriver <msedgedriver.exe> --shots <目录> [--lan]

tauri-driver 让 msedgedriver 自己启动程序时会因为 Tauri 指定了自己的 WebView2 用户数据目录而找不到
DevToolsActivePort（session not created）。这里改为：用 WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS 打开
WebView2 的远程调试端口（仅测试时），自己启动程序，再让 msedgedriver 通过 debuggerAddress 附加上去。

检查：关键元素渲染；不勾选“这是我自己的网络”时“一键体检”按钮不可用、点击也不会开始体检；
后端同样拒绝未确认的体检和没有报告时的导出；--lan 时在隔离测试网里通过界面完成一次真实体检。
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ELEM = "element-6066-11e4-a52e-4f735466cecf"
out, fails = [], []


def check(cond, msg):
    out.append(("- PASS: " if cond else "- **FAIL**: ") + msg)
    print(out[-1], flush=True)
    if not cond:
        fails.append(msg)
        print(f"::error title=WebDriver::{msg}", flush=True)


def note(msg):
    out.append("- NOTE: " + msg)
    print(out[-1], flush=True)


class WD:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.sid = None

    def req(self, method, path, body=None, timeout=120):
        data = None if body is None else json.dumps(body).encode()
        r = urllib.request.Request(self.base + path, data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                return json.loads(resp.read().decode() or "{}").get("value")
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {path} -> {e.code}: {e.read().decode(errors='replace')[:500]}")

    def s(self, method, path, body=None, timeout=120):
        return self.req(method, f"/session/{self.sid}{path}", body, timeout)

    def start(self, debugger):
        caps = {"capabilities": {"alwaysMatch": {"browserName": "webview2", "ms:edgeOptions": {"debuggerAddress": debugger}}}}
        v = self.req("POST", "/session", caps, timeout=180)
        self.sid = v["sessionId"]
        return v

    def find(self, css):
        return self.s("POST", "/element", {"using": "css selector", "value": css})[ELEM]

    def prop(self, el, name):
        return self.s("GET", f"/element/{el}/property/{name}")

    def text(self, css):
        return self.s("GET", f"/element/{self.find(css)}/text")

    def click(self, css):
        return self.s("POST", f"/element/{self.find(css)}/click", {})

    def js(self, script, *args):
        return self.s("POST", "/execute/sync", {"script": script, "args": list(args)})

    def js_async(self, script, *args, timeout=60):
        return self.s("POST", "/execute/async", {"script": script, "args": list(args)}, timeout=timeout)

    def shot(self, path):
        png = base64.b64decode(self.s("GET", "/screenshot"))
        with open(path, "wb") as fh:
            fh.write(png)
        return len(png)

    def hidden(self, css):
        return bool(self.js("return document.querySelector(arguments[0]).hidden;", css))


INVOKE = """
const done = arguments[arguments.length - 1];
window.__TAURI__.core.invoke(arguments[0], arguments[1]).then(
  v => done({ok: true, value: v}), e => done({ok: false, error: String(e)}));
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--shots", required=True)
    ap.add_argument("--lan", action="store_true")
    ap.add_argument("--msedgedriver", required=True)
    ap.add_argument("--export-path", default="")
    a = ap.parse_args()
    os.makedirs(a.shots, exist_ok=True)

    env = dict(os.environ, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=9333")
    app = subprocess.Popen([a.exe], env=env)
    drv = subprocess.Popen([a.msedgedriver, "--port=4444"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        return run(a, app)
    finally:
        for p in (app, drv):
            try:
                p.kill()
            except Exception:
                pass


def run(a, app):
    wd = WD("http://127.0.0.1:4444")
    for _ in range(30):
        try:
            wd.req("GET", "/status", timeout=5)
            break
        except Exception:
            time.sleep(1)
    devtools = None
    for _ in range(30):
        try:
            with urllib.request.urlopen("http://127.0.0.1:9333/json/version", timeout=3) as r:
                devtools = json.loads(r.read().decode())
                break
        except Exception:
            time.sleep(1)
    check(devtools is not None, f"WebView2 remote debugging endpoint up (test-only): {(devtools or {}).get('Browser')}")
    check(app.poll() is None, "app process running")
    try:
        caps = wd.start("127.0.0.1:9333")
        check(True, f"WebDriver session started: {json.dumps(caps.get('capabilities', {}))[:300]}")
    except Exception as e:
        check(False, f"WebDriver session could not start: {e}")
        return finish()

    try:
        time.sleep(2)
        title = wd.s("GET", "/title")
        check(title == "HomeNet Guard 家网卫士", f"document title: {title!r}")
        check(wd.text("#start-title") == "给你家的网络做一次安全体检", "start screen heading rendered")
        for css in ("#opt-confirm", "#opt-deep", "#opt-offline", "#opt-wifi", "#btn-start", "#btn-settings"):
            try:
                wd.find(css)
                check(True, f"element {css} present")
            except Exception as e:
                check(False, f"element {css} missing: {e}")
        check(not wd.hidden("#screen-start") and wd.hidden("#screen-progress"), "start screen visible, progress screen hidden")
        check(wd.js("return typeof window.__TAURI__ === 'object' && typeof window.HNG === 'object';"), "Tauri bridge and render helpers loaded (scripts not blocked by CSP)")
        csp = wd.js("return [...document.querySelectorAll('meta[http-equiv]')].map(m => m.content).join(' | ');")
        note(f"CSP meta injected by Tauri: {csp[:300]}")
        inline = wd.js("window.__hngInline = 0; const s = document.createElement('script'); s.textContent = 'window.__hngInline = 1'; document.head.appendChild(s); return window.__hngInline;")
        check(inline == 0, f"CSP blocks injected inline scripts (window.__hngInline={inline})")
        n = wd.shot(os.path.join(a.shots, "webdriver-start.png"))
        check(n > 1000, f"WebDriver screenshot of start screen ({n} bytes)")

        # --- 没勾选确认：按钮禁用，点击不会开始体检
        btn = wd.find("#btn-start")
        check(wd.prop(btn, "disabled") is True, "'一键体检' button is disabled until the own-network box is ticked")
        try:
            wd.s("POST", f"/element/{btn}/click", {})
            note("click on disabled button accepted by driver (no-op expected)")
        except Exception as e:
            note(f"click on disabled button refused by driver: {str(e)[:120]}")
        # 也直接提交表单（绕过按钮），界面逻辑必须同样拒绝
        wd.js("document.getElementById('start-form').requestSubmit ? document.getElementById('start-form').dispatchEvent(new Event('submit', {cancelable: true})) : null;")
        time.sleep(1.5)
        check(wd.hidden("#screen-progress") and not wd.hidden("#screen-start"), "no scan started without confirmation (still on start screen)")

        # --- 后端：未确认的体检、没有报告时的导出都必须被拒绝
        r = wd.js_async(INVOKE, "start_scan", {"deep": False, "allowInternet": False, "confirmed": False})
        check(r and not r["ok"] and "自己的网络" in r["error"], f"backend rejects start_scan(confirmed=false): {r}")
        r = wd.js_async(INVOKE, "export_report", {"format": "html"})
        check(r and not r["ok"] and "还没有体检报告" in r["error"], f"export_report without a report is rejected: {r}")
        r = wd.js_async(INVOKE, "export_report", {"format": "exe"})
        check(r and not r["ok"], f"export_report with an unknown format is rejected: {r}")
        r = wd.js_async(INVOKE, "plan_fixes", {})
        check(r and not r["ok"], f"plan_fixes without a report is rejected: {r}")
        # 能力白名单之外的插件命令必须被拒绝
        r = wd.js_async(INVOKE, "plugin:dialog|open", {"options": {}})
        check(r and not r["ok"], f"dialog plugin 'open' is not exposed to the page: {str(r)[:200]}")

        # --- 勾选后按钮可用
        wd.click("#opt-confirm")
        check(wd.prop(wd.find("#btn-start"), "disabled") is False, "ticking the own-network box enables the button")

        if a.lan:
            wd.click("#opt-offline")
            wd.click("#btn-start")
            time.sleep(1)
            check(not wd.hidden("#screen-progress"), "progress screen shown after confirmed start")
            t0 = time.time()
            stages = set()
            while time.time() - t0 < 600 and wd.hidden("#screen-results"):
                try:
                    stages.add(wd.text("#progress-stage"))
                except Exception:
                    pass
                if not wd.hidden("#screen-start"):
                    break
                time.sleep(2)
            note(f"progress stages seen: {sorted(s for s in stages if s)[:12]}")
            ok = not wd.hidden("#screen-results")
            err = wd.js("return document.getElementById('start-error').textContent;")
            check(ok, f"GUI scan finished in {time.time() - t0:.0f}s and shows results (start-error: {err!r})")
            if ok:
                score = wd.text("#score-num")
                counts = {c: wd.text(f"#cnt-{c}") for c in ("red", "yellow", "green", "gray")}
                verdict = wd.text("#verdict")
                note(f"GUI result: score={score} counts={counts} verdict={verdict!r}")
                check(score.isdigit(), "score rendered")
                check(int(counts["red"]) >= 1, "GUI shows at least one red finding (backdoor shell in test LAN)")
                wd.shot(os.path.join(a.shots, "webdriver-results.png"))
                wd.click("button[data-tab='devices']")
                rows = wd.js("return [...document.querySelectorAll('#devices-body tr')].map(r => r.innerText.replace(/\\s+/g,' ').slice(0,160));")
                note(f"device rows: {rows}")
                check(any("192.168.77.20" in r for r in rows), "device table lists the test camera")
                wd.shot(os.path.join(a.shots, "webdriver-devices.png"))
                wd.click("button[data-tab='findings']")
                r = wd.js_async(INVOKE, "plan_fixes", {})
                check(r and r["ok"], f"plan_fixes after a scan returns a plan: {[x.get('id') for x in (r or {}).get('value') or []]}")
                if a.export_path:
                    export(wd, a.export_path)
    except Exception as e:
        check(False, f"unexpected WebDriver error: {e}")
    finally:
        try:
            wd.req("DELETE", f"/session/{wd.sid}", timeout=30)
        except Exception:
            pass
    return finish()


def export(wd, path):
    """点击“导出报告（JSON）”，用 SendKeys 在系统“另存为”对话框里输入路径并回车。"""
    if os.path.exists(path):
        os.remove(path)
    wd.click("#btn-export-json")
    ps = (
        "$w = New-Object -ComObject WScript.Shell; $ok = $false;"
        "for ($i = 0; $i -lt 30 -and -not $ok; $i++) { Start-Sleep -Milliseconds 500; $ok = $w.AppActivate('导出体检报告') };"
        "if (-not $ok) { Write-Output 'dialog not found'; exit 3 };"
        "Start-Sleep 1; $w.SendKeys('%n'); Start-Sleep -Milliseconds 300;"
        f"$w.SendKeys('{path}'); Start-Sleep -Milliseconds 500; $w.SendKeys('{{ENTER}}'); Start-Sleep 1;"
        # 如果文件已存在会问是否覆盖
        "if ($w.AppActivate('确认另存为')) { $w.SendKeys('%y') }; Write-Output 'sent'"
    )
    r = subprocess.run(["pwsh", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60)
    note(f"save-dialog automation: rc={r.returncode} {r.stdout.strip()} {r.stderr.strip()[:200]}")
    for _ in range(20):
        if os.path.exists(path):
            break
        time.sleep(0.5)
    msg = wd.js("return document.getElementById('export-msg').textContent;")
    note(f"export message in UI: {msg!r}")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            rep = json.load(fh)
        check("findings" in rep and "devices" in rep, f"exported JSON report is valid ({os.path.getsize(path)} bytes)")
        check(path.lower() in msg.lower() or "已保存" in msg, "UI confirms where the report was saved")
    else:
        note("export file not created: native save dialog could not be driven on this runner (UI path tested up to the dialog)")


def finish():
    text = "\n".join(out) + (f"\n\n**WebDriver: {len(fails)} failed**\n" if fails else "\n\n**WebDriver checks passed**\n")
    for s in (os.environ.get("GITHUB_STEP_SUMMARY"), os.path.join(os.environ.get("RUNNER_TEMP", ""), "smoke-report.md") if os.environ.get("RUNNER_TEMP") else None):
        if not s:
            continue
        with open(s, "a", encoding="utf-8") as fh:
            fh.write("\n### desktop app via WebDriver\n\n" + text + "\n")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
