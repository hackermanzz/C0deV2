"""Check the input map and model picker with an owned zero-lead PHP fixture."""

import argparse
from time import monotonic
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from browser_explorer import upload


FIXTURE = {
    "name": "input-map-browser-fixture.php",
    "mimeType": "text/plain",
    "buffer": b"<?php\n$header = $_SERVER['HTTP_X_DISPLAY'];\n$body = file_get_contents('php://input');\n",
}


def review_resubmission(page, base, revision):
    page.goto(base + "/classic")
    page.locator(f'button[data-project="{revision}"]').click()
    page.locator("#rfile").set_input_files(FIXTURE)
    page.locator("#resubmit-review-model").select_option("off")
    with page.expect_response(lambda response: urlsplit(response.url).path == f"/resubmit/{revision}"
                              and response.request.method == "POST") as sent:
        page.locator("#resubmit-upload").click()
    assert sent.value.status == 202, sent.value.text()
    job = sent.value.text()
    deadline = monotonic() + 30
    while monotonic() < deadline:
        response = page.request.get(f"{base}/status/{job}")
        if response.status == 201:
            return response.json()
        assert response.status == 202, (response.status, response.text())
        page.wait_for_timeout(350)
    raise AssertionError("Static-only resubmission timed out")


def verify(page, other, base):
    first = upload(page, base, FIXTURE, provider="local")
    assert first["review_leads"] == 0 and first["review_inputs"] == 2, first
    assert first["ai_inputs_reviewed"] == 2, first
    notice = page.locator("#alerts")
    expect(notice.get_by_role("link", name="2 input markers")).to_be_visible(timeout=15_000)
    expect(notice).to_contain_text("AI reviewed 2 of 2 inputs")
    notice.get_by_role("link", name="2 input markers").click()
    expect(page.get_by_role("heading", name="Input map")).to_be_visible()
    expect(page.locator(".input-map")).to_contain_text("reviewed 2 of 2 input markers")
    page.get_by_role("link", name="Back to Explore").click()
    expect(page.locator(".input-start")).to_contain_text("2 potential input markers")
    page.get_by_role("link", name="1 HTTP header marker").click()
    page.get_by_role("link", name="HTTP headers · 1").click()
    expect(page.locator(".flow-leads")).to_contain_text("VLD recorded a read of $_SERVER")
    expect(page.locator(".flow-leads")).to_contain_text("Source")
    expect(page.locator(".flow-leads")).to_contain_text("verified")
    source = page.get_by_role("link", name="input-map-browser-fixture.php:2")
    expect(source).to_be_visible()
    source.click()
    expect(page.locator("#source-excerpt")).to_have_text("$_SERVER['HTTP_X_DISPLAY']")
    assert other.request.get(page.url).status == 403
    second = review_resubmission(page, base, first["new"])
    assert second["review_inputs"] == 2 and second["ai_inputs_reviewed"] == 0
    page.goto(f"{base}/explore/{second['new']}/inputs")
    expect(page.get_by_text("Model review was off for this report.")).to_be_visible()
    page.goto(base + "/")
    token = page.locator("meta[name='codevisor-request-token']").get_attribute("content")
    for result in (first, second):
        reply = page.request.post(f"{base}/delete_file/{result['new']}",
                                  headers={"X-Codevisor-Request-Token": token}, max_redirects=0)
        assert reply.status in {302, 303}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    if urlsplit(base).hostname not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("Use a local deployment.")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        owner, other = browser.new_context(), browser.new_context()
        verify(owner.new_page(), other, base)
        print(f"Chromium {browser.version}: zero-lead input markers, real local model checks, exact header link, "
              "owner isolation, and the static-only resubmit picker passed.")
        browser.close()


if __name__ == "__main__":
    main()
