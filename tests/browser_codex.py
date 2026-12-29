"""Opt-in live ChatGPT check. Uses a generated PHP fixture and the signed-in workstation's Codex allowance."""

import argparse
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def verify(browser, base, screenshots):
    owner = browser.new_context(viewport={"width": 1376, "height": 850})
    stranger = browser.new_context()
    page = owner.new_page()
    revisions = []
    try:
        page.goto(base + "/")
        token = page.locator('meta[name="codevisor-request-token"]').get_attribute("content")
        for attempt in range(2):
            if attempt:
                page.goto(base + "/#projects")
                page.get_by_role("link", name="Resubmit", exact=True).click()
            picker = page.locator("#studio-model")
            assert picker.input_value() in ("local", "off")
            choice = picker.locator('optgroup[data-provider="codex"] option').first
            expect(choice).to_be_enabled()
            picker.select_option(choice.get_attribute("value"))
            option = "Codex (ChatGPT) · " + picker.input_value().partition(":")[2]
            assert "API key" not in page.locator("body").inner_text()
            page.locator("#project-file").set_input_files({
                "name": "Caption.php", "mimeType": "text/plain",
                "buffer": b"<?php\n$caption = $_SERVER['HTTP_X_CAPTION'];\n",
            })
            if screenshots and not attempt:
                screenshots.mkdir(exist_ok=True, parents=True)
                page.screenshot(path=screenshots / "codex-choice.png", full_page=True)
            page.get_by_role("button", name="Analyze project").click()
            page.wait_for_url("**/studio/*", timeout=30000)
            revision = urlsplit(page.url).path.split("/")[-1]
            revisions.append(revision)
            status = base + urlsplit(page.url).path + "/model"
            page.locator(".tabs").get_by_role("link", name="Source", exact=True).click()
            assert stranger.request.get(status).status == 403
            expect(page.locator("mark")).to_have_text("$_SERVER['HTTP_X_CAPTION']")
            pending = page.locator("[data-model-status]").count()
            expect(page.locator("#model-panel")).to_contain_text("verified", timeout=100000)
            expect(page.locator("#model-panel")).to_contain_text(option)
            assert owner.request.get(status).json()["state"] == "complete"
            summary = page.locator("#model-panel").inner_text().splitlines()[-1]
            page.goto(f"{base}/explore/{revision}/inputs")
            expect(page.locator(".input-map")).to_contain_text("Codex (ChatGPT) reviewed 1 of 1 input marker.")
            expect(page.locator(".flow-leads")).to_contain_text("verified")
            if screenshots and not attempt:
                page.screenshot(path=screenshots / "codex-result.png", full_page=True)
            page.get_by_role("link", name="Caption.php:2").click()
            expect(page.locator("#source-excerpt")).to_have_text("$_SERVER['HTTP_X_CAPTION']")
            assert stranger.request.get(page.url).status == 403
            print("Resubmit" if attempt else "Upload", option, "pending", bool(pending), summary, "owner isolation passed")
    finally:
        for revision in revisions:
            response = owner.request.post(f"{base}/delete_file/{revision}", max_redirects=0,
                                          headers={"X-Codevisor-Request-Token": token})
            assert response.status in (302, 303)
        owner.close()
        stranger.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    if urlsplit(args.url).hostname not in ("localhost", "127.0.0.1", "::1"):
        parser.error("Use a loopback deployment")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome")
        verify(browser, args.url.rstrip("/"), args.screenshots)
        browser.close()
