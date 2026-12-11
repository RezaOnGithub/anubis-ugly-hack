#!/usr/bin/env python3
"""Real-browser run of the whole flow (headless Chromium via Playwright).

Opens the gate URL, lets Anubis's challenge run, and expects to end up on
https://<token>.<app base>/<same path> served by the backend. Then visits the
gate a second time and expects the same token hostname again.

Run with: ~/.local/share/playwright-venv/bin/python test/browser.py [--local]
"""
import argparse
import os
import re
import sys
import time

os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", os.path.expanduser("~/.local/share/ms-playwright"))
from playwright.sync_api import sync_playwright  # noqa: E402



def default_domain():
    """DOMAIN from the environment or .local/poc.env, like poc.sh."""
    if os.environ.get("DOMAIN"):
        return os.environ["DOMAIN"]
    env = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".local", "poc.env")
    if os.path.exists(env):
        for line in open(env):
            if line.strip().startswith("DOMAIN="):
                return line.strip().split("=", 1)[1].strip("'\"")
    return "example.com"


ap = argparse.ArgumentParser()
ap.add_argument("--domain", default=default_domain())
ap.add_argument("--path", default="/hello?x=1")
ap.add_argument("--out", default=".local/shots")
ap.add_argument("--local", action="store_true",
                help="POC_LOCAL=1 stack: port 8443 on 127.0.0.1, throwaway CA (cert errors ignored)")
ap.add_argument("--timeout", type=int, default=120, help="seconds allowed for the challenge")
a = ap.parse_args()

port = ":8443" if a.local else ""
gate_url = f"https://gate.{a.domain}{port}{a.path}"
token_url = re.compile(rf"^https://([a-z2-7]{{32}})\.app\.{re.escape(a.domain)}{re.escape(port)}{re.escape(a.path)}$")
launch_args = ["--no-sandbox", "--disable-dev-shm-usage"]
if a.local:
    launch_args.append(f"--host-resolver-rules=MAP *.{a.domain} 127.0.0.1")
os.makedirs(a.out, exist_ok=True)


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


with sync_playwright() as p:
    browser = p.chromium.launch(args=launch_args)
    ctx = browser.new_context(ignore_https_errors=a.local, viewport={"width": 1100, "height": 700})
    page = ctx.new_page()
    docs = []  # (url, status, cert subject, cert issuer) for every top-level document
    page.on("response", lambda r: docs.append(
        (r.url, r.status, (r.security_details() or {}).get("subjectName"), (r.security_details() or {}).get("issuer")))
        if r.request.is_navigation_request() and r.frame == page.main_frame else None)

    t0 = time.time()
    page.goto(gate_url, wait_until="domcontentloaded")
    print(f"1. opened {gate_url}\n   page title: {page.title()!r}")
    page.screenshot(path=f"{a.out}/1-challenge.png")
    try:
        page.wait_for_url(token_url, timeout=a.timeout * 1000)
    except Exception as e:
        page.screenshot(path=f"{a.out}/failed.png")
        fail(f"never reached a token hostname; stuck at {page.url} ({type(e).__name__})")
    first = page.url
    print(f"2. challenge passed after {time.time() - t0:.1f}s, landed on\n   {first}")
    body = page.inner_text("body")
    if "Hello from the backend" not in body:
        fail("landing page is not the backend's page")
    page.screenshot(path=f"{a.out}/2-backend.png")
    print("   " + "\n   ".join(l for l in body.splitlines() if l.strip()))

    # A token is a function of (expiry second, address): wait, so that an equal
    # hostname on the second visit can only come from the sticky cookie.
    page.wait_for_timeout(1500)
    page.goto(gate_url, wait_until="domcontentloaded")
    page.wait_for_url(token_url, timeout=a.timeout * 1000)
    print(f"3. second visit to the gate landed on\n   {page.url}")
    if page.url != first:
        fail("second visit got a different hostname (sticky token not working)")

    print("top-level documents and the certificate each was served with:")
    for url, status, subj, issuer in docs:
        print(f"   {status} {url[:90]}\n       cert subject={subj!r} issuer={issuer!r}")
    browser.close()
print("OK")
