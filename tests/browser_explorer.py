"""Verify the explorer in a disposable loopback workstation."""

import argparse
import io
import json
from pathlib import Path
import statistics
from time import monotonic
from urllib.parse import urlsplit
from zipfile import ZIP_DEFLATED, ZipFile

from playwright.sync_api import expect, sync_playwright


def fixture():
    buffer = io.BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("Web/Index.php", """<?php
function OpenGarden() {
    ShowGarden();
}
""")
        archive.writestr("Views/Garden.php", """<?php
function ShowGarden() {
    $plant = $_GET['plant'];
    $message = 'Garden plant: ' . $plant;
    echo $message;
}
""")
        archive.writestr("Data/Colors.php", "<?php\n" + "\n".join(
            f"function ColorSample{index}() {{ return 'color-{index}'; }}" for index in range(32)
        ))
    return {"name": "garden-explorer.zip", "mimeType": "application/zip", "buffer": buffer.getvalue()}


def upload(page, base, attachment, provider=None):
    page.goto(base + "/classic")
    page.locator("#file").set_input_files(attachment)
    if provider is not None:
        page.locator("#upload-review-model").select_option(provider)
    with page.expect_response(lambda response: urlsplit(response.url).path == "/upload"
                              and response.request.method == "POST") as sent:
        page.locator("#yes").click()
    assert sent.value.status == 202, sent.value.text()
    job = sent.value.text()
    deadline = monotonic() + 920
    while monotonic() < deadline:
        response = page.request.get(f"{base}/status/{job}")
        if response.status == 201:
            return response.json()
        assert response.status == 202, (response.status, response.text())
        page.wait_for_timeout(750)
    raise AssertionError("Worker did not publish the revision")


def verify_fixture(context, stranger, base, screenshots):
    page = context.new_page()
    result = upload(page, base, fixture())
    assert result["review_leads"] == 1
    expect(page.get_by_role("link", name="1 potential flow lead")).to_be_visible(timeout=15_000)
    revision = result["new"]
    expect(page.get_by_role("row").filter(has_text=revision)).to_be_visible()
    page.get_by_role("row").filter(has_text=revision).get_by_role("link", name="Explore").click()
    expect(page.locator(".scope-choice")).to_have_count(24)
    page.get_by_role("link", name="Next", exact=True).click()
    expect(page.locator(".scope-choice")).to_have_count(13)

    page.get_by_role("searchbox", name="Search scopes").fill("showgarden")
    page.get_by_role("button", name="Find scopes").click()
    expect(page.locator(".scope-choice")).to_have_count(1)
    page.locator(".scope-choice").click()
    selected = page.locator(".selected-head")
    expect(selected.get_by_role("heading", name="ShowGarden")).to_be_visible()
    expect(selected).to_contain_text("source/Views/Garden.php")
    selected.get_by_role("button", name="Pin scope").click()
    incoming = page.get_by_role("region", name="Calls into this scope")
    expect(incoming).to_contain_text("source/Web/Index.php:3")
    expect(incoming).to_contain_text("source/Views/Garden.php:2")
    incoming.get_by_role("link", name="Open call source", exact=False).click()
    expect(page.locator("#source-excerpt")).to_have_text("ShowGarden")
    page.go_back()
    incoming.get_by_role("link", name="OpenGarden", exact=True).click()
    expect(selected.get_by_role("heading", name="OpenGarden")).to_be_visible()
    selected.get_by_role("button", name="Pin scope").click()
    page.reload()
    pins = page.locator("[data-pin-list]")
    expect(pins.locator("li")).to_have_count(2)
    pins.get_by_role("link", name="ShowGarden", exact=False).click()
    expect(selected.get_by_role("heading", name="ShowGarden")).to_be_visible()

    inspector = page.locator("#explorer-review")
    expect(inspector).to_contain_text("source/Views/Garden.php:3")
    expect(inspector).to_contain_text("source/Views/Garden.php:5")
    page.get_by_text("Manual review exchange and saved suggestions", exact=True).click()
    packet_link = page.get_by_role("link", name="Download evidence JSON").get_attribute("href")
    packet = page.request.get(base + packet_link).json()
    pair = packet["candidate_refs"][0]
    suggestion = {
        "revision": revision, "scope_id": packet["scope"]["id"],
        "file_sha256": packet["scope"]["file_sha256"],
        "origin_instruction": pair["origin_index"], "sink_instruction": pair["sink_index"],
        "summary": "Review how the plant name reaches output.",
        "uncertainty": "The output context needs review.",
        "remediation": "Encode the value for the output context.",
    }
    page.get_by_text("Import a model suggestion", exact=True).click()
    page.get_by_label("Suggestion JSON for ShowGarden").fill(json.dumps(suggestion))
    page.get_by_role("button", name="Save for review").click()
    expect(inspector.locator(".review-message")).to_have_text("Model suggestion saved for review.")
    expect(inspector.get_by_text("Model suggestion · Review required")).to_be_visible()

    outsider = stranger.new_page()
    outsider.goto(base + "/")
    assert outsider.request.get(f"{base}/explore/{revision}").status == 403
    assert outsider.request.get(base + packet_link).status == 403
    if screenshots:
        page.evaluate("window.scrollTo(0, 0)")
        page.screenshot(path=screenshots / "explorer-desktop.png")
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
    if screenshots:
        page.screenshot(path=screenshots / "explorer-mobile.png")
    print("Owned two-file flow and cross-file navigation, 24-scope pagination, pins, model import, "
          "owner isolation, and 390 px layout passed.", flush=True)
    page.close()
    outsider.close()


def verify_archive(context, base, archive):
    page = context.new_page()
    started = monotonic()
    result = upload(page, base, archive)
    elapsed = monotonic() - started
    revision = result["new"]
    explorer = f"{base}/explore/{revision}"
    page.goto(explorer)
    expect(page.locator(".panel-title")).to_contain_text("3356 scopes · 692 files")
    expect(page.locator(".scope-choice")).to_have_count(24)
    assert not page.locator("svg, canvas, iframe, object").count()
    scope = page.locator(".scope-choice").first.get_attribute("href")
    page.goto(base + scope)
    legacy = page.locator(".selected-head").get_by_role("link", name="Legacy line graph").get_attribute("href")
    for label, path in (("Explorer", scope), ("Legacy scope", legacy)):
        samples = []
        for _ in range(5):
            start = monotonic()
            response = page.request.get(base + path, timeout=30_000)
            assert response.status == 200, response.status
            response_bytes = len(response.body())
            samples.append((monotonic() - start) * 1000)
        print(f"{label} median {statistics.median(samples):.1f} ms, {response_bytes:,} HTML bytes", flush=True)
    print(f"Large archive published in {elapsed:.1f}s, 692 files and 3,356 scopes, "
          f"{result['review_leads']} saved local evidence leads.", flush=True)
    page.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    if urlsplit(base).hostname not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("Use a disposable loopback deployment.")
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        owner = browser.new_context(viewport={"width": 1366, "height": 930})
        stranger = browser.new_context()
        off_origin = []
        errors = []

        def restrict(route):
            if urlsplit(route.request.url).netloc == urlsplit(base).netloc:
                route.continue_()
            else:
                off_origin.append(route.request.url)
                route.abort()

        for context in (owner, stranger):
            context.route("**/*", restrict)
            context.on("page", lambda page: page.on("pageerror", lambda error: errors.append(str(error))))
        verify_fixture(owner, stranger, base, args.screenshots)
        if args.archive:
            verify_archive(owner, base, args.archive)
        assert not off_origin, off_origin
        assert not errors, errors
        print(f"Chromium {browser.version} had no off-origin page requests or page errors.")
        browser.close()


if __name__ == "__main__":
    main()
