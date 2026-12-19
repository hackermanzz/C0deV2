"""Exercise a fresh Compose stack without signing in, logging codes or submitting a review."""

import sys
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def verify(browser, base):
    owner = browser.new_page()
    stranger = browser.new_page(viewport={"width": 390, "height": 844})
    owner.goto(base + "/#connect-accounts")
    stranger.goto(base + "/#connect-accounts")
    assert owner.request.get(base + "/connect/status").json().get("managed")
    for key in ("codex", "claude"):
        row = owner.locator(f'[data-account="{key}"]')
        action = row.locator("[data-connect-action]")
        expect(action).to_have_text("Connect")
        action.click()
        try:
            expect(row.locator("[data-login]")).to_be_visible(timeout=20000)
            link = row.locator("[data-login-link]").get_attribute("href")
            if key == "codex":
                assert link == "https://auth.openai.com/codex/device"
                assert row.locator("[data-device-code]").text_content()
            else:
                assert link.startswith("https://claude.ai/oauth/authorize?")
                expect(row.locator("[data-return-code] input")).to_be_visible()
            other = stranger.request.get(base + "/connect/status").json()["accounts"][key]
            assert other["state"] == "busy" and "login" not in other
            assert stranger.evaluate("document.documentElement.scrollWidth <= innerWidth")
            owner.reload()
            expect(row.locator("[data-login]")).to_be_visible()
            assert row.locator("[data-login-link]").get_attribute("href") == link
        finally:
            if action.inner_text() == "Cancel":
                action.click()
        expect(action).to_have_text("Connect")
        expect(row.locator("[data-login]")).to_be_hidden()
        assert not row.locator("[data-login-link]").get_attribute("href")
        print(key, "prompt, isolation, reload, cancel passed")


if __name__ == "__main__":
    base = sys.argv[1].rstrip("/")
    if urlsplit(base).hostname not in ("localhost", "127.0.0.1"):
        raise SystemExit("Use a fresh loopback Compose project")
    with sync_playwright() as playwright:
        with playwright.chromium.launch(channel="chrome") as browser:
            verify(browser, base)
