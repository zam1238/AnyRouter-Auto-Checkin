#!/usr/bin/env python3

import os
import sys
import html
import json
import socket
import subprocess
import tempfile
import time
import requests
import traceback
from datetime import datetime
from playwright.sync_api import sync_playwright

USER_ID = (os.getenv("USER_ID") or "").strip()
SESSION = (os.getenv("SESSION") or "").strip()
ACCESS_TOKEN = (os.getenv("ACCESS_TOKEN") or "").strip()
TG_BOT_TOKEN = (os.getenv("TG_BOT_TOKEN") or "").strip()
TG_CHAT_ID = (os.getenv("TG_CHAT_ID") or "").strip()
HY2_PROXY_URL = (os.getenv("HY2_PROXY_URL") or "").strip()
try:
    SOCKS_PORT = int((os.getenv("SOCKS_PORT") or "51080").strip())
except ValueError:
    SOCKS_PORT = 51080

SITE_URL = "https://anyrouter.top"
QUOTA_PER_DOLLAR = 500000
WAF_COOKIE_NAMES = ["acw_tc", "cdn_sec_tc", "acw_sc__v2"]
_hysteria_proc = None
_hysteria_config_path = None


def log(level: str, msg: str):
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{level}] {msg}", flush=True)


def _redact(text) -> str:
    text = str(text)
    if HY2_PROXY_URL:
        text = text.replace(HY2_PROXY_URL, "<redacted>")
    return text


def stop_hysteria():
    global _hysteria_proc, _hysteria_config_path
    proc = _hysteria_proc
    _hysteria_proc = None
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
    if _hysteria_config_path:
        try:
            os.unlink(_hysteria_config_path)
        except OSError:
            pass
        _hysteria_config_path = None


def start_hysteria():
    global _hysteria_proc, _hysteria_config_path
    if not HY2_PROXY_URL:
        log("INFO", "HY2_PROXY_URL not set; connecting directly")
        return None
    fd, path = tempfile.mkstemp(prefix="hysteria-", suffix=".yaml")
    _hysteria_config_path = path
    try:
        os.chmod(path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(f"server: {json.dumps(HY2_PROXY_URL)}\n")
            f.write("socks5:\n")
            f.write(f"  listen: 127.0.0.1:{SOCKS_PORT}\n")
        log("INFO", f"Starting hysteria client (socks5 127.0.0.1:{SOCKS_PORT})")
        _hysteria_proc = subprocess.Popen(
            ["hysteria", "client", "-c", path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        deadline = time.time() + 20
        while time.time() < deadline:
            if _hysteria_proc.poll() is not None:
                output = ""
                try:
                    output = _hysteria_proc.communicate(timeout=2)[0] or ""
                except Exception:
                    pass
                raise RuntimeError(
                    f"hysteria exited early (code {_hysteria_proc.returncode}): "
                    f"{_redact(output.strip())[:500]}"
                )
            try:
                with socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=1):
                    break
            except OSError:
                time.sleep(0.5)
        else:
            raise RuntimeError(f"hysteria socks5 port {SOCKS_PORT} did not open within 20s")
        proxy = f"socks5h://127.0.0.1:{SOCKS_PORT}"
        try:
            resp = requests.get(
                SITE_URL,
                proxies={"http": proxy, "https": proxy},
                timeout=15,
                allow_redirects=False,
            )
        except Exception as e:
            raise RuntimeError(f"hysteria preflight to {SITE_URL} failed: {_redact(e)}") from None
        log("INFO", f"Hysteria preflight OK ({SITE_URL} HTTP {resp.status_code})")
        return _hysteria_proc
    except Exception:
        stop_hysteria()
        raise


def send_telegram(message: str) -> bool:
    if not TG_BOT_TOKEN or not TG_CHAT_ID:
        log("WARN", "Telegram not configured; skipping")
        print(f"--- message ---\n{message}\n---------------")
        return False
    try:
        url = f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage"
        data = {
            "chat_id": TG_CHAT_ID,
            "text": message,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        resp = requests.post(
            url, json=data, timeout=30, proxies={"http": None, "https": None}
        )
        resp.raise_for_status()
        log("INFO", "Telegram message sent")
        return True
    except Exception as e:
        log("ERROR", f"Telegram send failed: {e}")
        return False


def get_waf_cookies() -> dict:
    log("INFO", f"Getting WAF cookies via browser ({SITE_URL}/sign-in)...")
    waf_cookies = {}
    launch_kwargs = {"headless": True}
    if HY2_PROXY_URL:
        launch_kwargs["proxy"] = {"server": f"socks5://127.0.0.1:{SOCKS_PORT}"}
    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        context = browser.new_context(
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/131.0.0.0 Safari/537.36"
            ),
            viewport={"width": 1280, "height": 800},
            locale="zh-CN",
        )
        page = context.new_page()
        try:
            page.goto(f"{SITE_URL}/sign-in", wait_until="networkidle", timeout=60000)
            page.wait_for_timeout(5000)
            cookies = context.cookies()
            for c in cookies:
                if c["name"] in WAF_COOKIE_NAMES:
                    waf_cookies[c["name"]] = c["value"]
            log("INFO", f"Got WAF cookies: {list(waf_cookies.keys())}")
        except Exception as e:
            log("ERROR", f"Failed to get WAF cookies: {_redact(e)}")
        finally:
            browser.close()
    return waf_cookies


def format_balance(quota) -> str:
    try:
        return f"${quota / QUOTA_PER_DOLLAR:.2f}"
    except Exception:
        return str(quota)


def run_checkin():
    if not USER_ID:
        log("ERROR", "USER_ID is empty")
        send_telegram("AnyRouter check-in failed: USER_ID is empty")
        sys.exit(1)
    if not SESSION and not ACCESS_TOKEN:
        log("ERROR", "SESSION and ACCESS_TOKEN are both empty; set at least one")
        send_telegram("AnyRouter check-in failed: SESSION and ACCESS_TOKEN are both empty")
        sys.exit(1)
    if ACCESS_TOKEN:
        log("INFO", "Using ACCESS_TOKEN auth")
    else:
        log("INFO", "Using SESSION cookie auth")
    waf_cookies = get_waf_cookies()
    if not waf_cookies:
        log("WARN", "No WAF cookies; request may be blocked")
    session = requests.Session()
    session.trust_env = False
    if HY2_PROXY_URL:
        proxy = f"socks5h://127.0.0.1:{SOCKS_PORT}"
        session.proxies.update({"http": proxy, "https": proxy})
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Origin": SITE_URL,
        "Referer": f"{SITE_URL}/console",
        "New-Api-User": USER_ID,
    }
    if ACCESS_TOKEN:
        headers["Authorization"] = f"Bearer {ACCESS_TOKEN}"
    session.headers.update(headers)
    for name, value in waf_cookies.items():
        session.cookies.set(name, value, domain="anyrouter.top")
    if SESSION:
        session.cookies.set("session", SESSION, domain="anyrouter.top")
    account_info = None
    balance_before = None
    try:
        resp = session.get(f"{SITE_URL}/api/user/self", timeout=30)
        log("INFO", f"User info status: {resp.status_code}")
        if resp.status_code == 200:
            data = resp.json()
            if data.get("success"):
                account_info = data.get("data", {})
                balance_before = account_info.get("quota")
                log(
                    "INFO",
                    f"User: {account_info.get('username')} "
                    f"balance: {format_balance(balance_before)}",
                )
            else:
                log("WARN", f"User info failed: {data.get('message')}")
        else:
            log("WARN", f"User info HTTP {resp.status_code}: {resp.text[:200]}")
    except Exception as e:
        log("WARN", f"User info error: {_redact(e)}")
    try:
        resp = session.post(f"{SITE_URL}/api/user/checkin", timeout=30)
        log("INFO", f"Check-in status: {resp.status_code}")
        if resp.status_code == 200:
            try:
                result = resp.json()
            except Exception:
                result = {"success": False, "message": resp.text[:200]}
            log("INFO", f"Check-in response: {result}")
            if result.get("success"):
                quota = result.get("data", {}).get("quota")
                reward_text = ""
                if quota is not None:
                    reward_text = f"\nReward: {format_balance(quota)}"
                balance_text = ""
                try:
                    resp2 = session.get(f"{SITE_URL}/api/user/self", timeout=30)
                    if resp2.status_code == 200:
                        d2 = resp2.json()
                        if d2.get("success"):
                            balance_text = f"\nBalance: {format_balance(d2['data'].get('quota'))}"
                except Exception:
                    pass
                username = account_info.get("username", USER_ID) if account_info else USER_ID
                message = (
                    f"<b>AnyRouter check-in OK</b>\n"
                    f"User: {html.escape(str(username))}"
                    f"{reward_text}{balance_text}"
                )
                log("INFO", "Check-in succeeded")
                send_telegram(message)
            else:
                msg = result.get("message", "unknown error")
                log("WARN", f"Check-in failed: {msg}")
                if any(k in str(msg).lower() for k in ["already", "repeat", "done", "\u5df2\u7b7e\u5230", "\u91cd\u590d\u7b7e\u5230", "\u4eca\u65e5\u5df2\u7b7e"]):
                    username = account_info.get("username", USER_ID) if account_info else USER_ID
                    balance_text = ""
                    if balance_before is not None:
                        balance_text = f"\nBalance: {format_balance(balance_before)}"
                    message = (
                        f"<b>AnyRouter already checked in today</b>\n"
                        f"User: {html.escape(str(username))}{balance_text}"
                    )
                    send_telegram(message)
                else:
                    send_telegram(f"<b>AnyRouter check-in failed</b>\nReason: {html.escape(str(msg))}")
                    sys.exit(1)
        else:
            log("ERROR", f"Check-in HTTP {resp.status_code}: {resp.text[:500]}")
            send_telegram(
                f"<b>AnyRouter check-in failed</b>\nHTTP {resp.status_code}: "
                f"{html.escape(resp.text[:200])}"
            )
            sys.exit(1)
    except SystemExit:
        raise
    except Exception as e:
        log("ERROR", f"Check-in error: {_redact(e)}")
        traceback.print_exc()
        send_telegram(f"<b>AnyRouter check-in error</b>\n{html.escape(_redact(e))}")
        sys.exit(1)


def main():
    log("INFO", "AnyRouter auto check-in starting")
    try:
        start_hysteria()
        run_checkin()
    except KeyboardInterrupt:
        log("INFO", "Interrupted")
        sys.exit(1)
    except Exception as e:
        log("ERROR", f"Fatal: {_redact(e)}")
        traceback.print_exc()
        send_telegram(f"<b>AnyRouter check-in error</b>\n{html.escape(_redact(e))}")
        sys.exit(1)
    finally:
        stop_hysteria()


if __name__ == "__main__":
    main()
