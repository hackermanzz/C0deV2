"""Upload an owned PHP fixture and follow the automatic review notification."""

import argparse
import io
from time import monotonic
from urllib.parse import urlsplit
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright

from browser_explorer import upload


def fixture():
    stream = io.BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr("Request/Label.php", """<?php
function StartReviewFixture() {
    $name = $_GET['name'];
    ReviewFixtureDisplay::printLabel($name);
}
""")
        archive.writestr("Page/Display.php", """<?php
class ReviewFixtureDisplay {
    public static function printLabel($name) { echo 'Name: ' . $name; }
}
""")
    return {"name": "automatic-review-fixture.zip", "mimeType": "application/zip", "buffer": stream.getvalue()}


def verify(page, stranger, base):
    started = monotonic()
    result = upload(page, base, fixture())
    elapsed = monotonic() - started
    assert result["ai_reviewed"] == 1, result
    alert = page.locator("#alerts")
    expect(alert).to_contain_text("AI reviewed 1", timeout=15_000)
    for title, path, excerpt in (
        ("Source line 3", "source/Request/Label.php", "$name = $_GET['name'];"),
        ("Sink line 3", "source/Page/Display.php", "echo 'Name: ' . $name;"),
    ):
        anchor = alert.get_by_role("link", name=title, exact=True)
        expect(anchor).to_be_visible()
        url = base + anchor.get_attribute("href")
        target = page.context.new_page()
        assert target.goto(url).status == 200
        expect(target.locator("#source-excerpt")).to_contain_text(excerpt)
        expect(target.get_by_text(path, exact=True)).to_be_visible()
        assert stranger.request.get(url).status == 403
        target.close()
    alert.get_by_role("link", name="1 potential flow lead").click()
    panel = page.locator("#explorer-review")
    expect(panel).to_contain_text("Local AI reviewed 1 of 1 leads")
    expect(panel).to_contain_text("Positional argument 1")
    expect(page.locator("#flow-coverage")).to_contain_text("1 of 1")
    expect(page.locator("#flow-coverage")).to_contain_text("$_GET")
    expect(panel.get_by_role("link", name="source/Request/Label.php:3").first).to_be_visible()
    expect(panel.get_by_role("link", name="source/Page/Display.php:3").first).to_be_visible()
    assert stranger.request.get(page.url).status == 403
    token = page.locator("meta[name='codevisor-request-token']").get_attribute("content")
    deleted = page.request.post(f"{base}/delete_file/{result['new']}",
                                headers={"X-Codevisor-Request-Token": token}, max_redirects=0)
    assert deleted.status in {302, 303}
    print(f"Owned fixture published with a model review in {elapsed:.1f}s.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    if urlsplit(base).hostname not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("Use a local deployment.")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        owner = browser.new_context()
        stranger = browser.new_context()
        denied = []

        def same_origin(route):
            if urlsplit(route.request.url).netloc == urlsplit(base).netloc:
                route.continue_()
            else:
                denied.append(route.request.url)
                route.abort()

        owner.route("**/*", same_origin)
        verify(owner.new_page(), stranger, base)
        assert not denied, denied
        print(f"Chromium {browser.version}: upload, automatic local model review, notification, both exact source links, and owner isolation passed.")
        browser.close()


if __name__ == "__main__":
    main()
