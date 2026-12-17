"""Exercise a disposable workstation profile in a real, offline-routed Chromium."""

import argparse
from urllib.parse import urlencode, urlsplit

from playwright.sync_api import expect, sync_playwright


SOURCE = b"""<?php
function willow() {
    return '<green>';
}
function canopy() {
    return willow();
}
"""


def upload(page, base, source, prior_revision=None):
    page.goto(base + "/classic")
    pending = "Object.keys(JSON.parse(localStorage.getItem('pendingTasks') || '{}'))"
    prior = page.evaluate(pending)
    if prior_revision is None:
        field = page.locator("#file")
        button = page.locator("#yes")
        route = "/upload"
    else:
        page.locator(f"button[data-project='{prior_revision}']").click()
        modal = page.locator("#myModal")
        field = modal.locator("#rfile")
        button = modal.get_by_role("button", name="Upload", exact=True)
        route = f"/resubmit/{prior_revision}"
    field.set_input_files({
        "name": "regenerate-garden.php", "mimeType": "text/plain", "buffer": source,
    })
    with page.expect_response(lambda response: urlsplit(response.url).path == route
                              and response.request.method == "POST") as uploaded:
        button.click()
    response = uploaded.value
    assert response.status == 202, (response.status, "Browser upload was not accepted")
    token_handle = page.wait_for_function(f"prior => {pending}.find(id => !prior.includes(id))", arg=prior)
    token = token_handle.json_value()
    revision = None
    for _ in range(120):
        result = page.request.get(f"{base}/status/{token}")
        if result.status == 201:
            revision = result.json()["new"]
            break
        assert result.status == 202, (result.status, result.text())
        page.wait_for_timeout(250)
    assert revision, "Timed out waiting for the disposable worker to publish"
    return revision


def assert_renderer(page, renderer):
    if renderer == "python_viz":
        iframe = page.locator("iframe[sandbox='allow-scripts']")
        expect(iframe).to_have_count(1)
        frame = iframe.content_frame
        expect(frame.locator("canvas")).to_be_visible()
    else:
        page.wait_for_function("""() => document.querySelector('object#svgFrame')
            ?.contentDocument?.documentElement?.localName === 'svg'""")


def verify(browser, base, renderer, *, isolated):
    off_origin = []
    errors = []
    host = urlsplit(base).netloc
    owner = browser.new_context()
    stranger = browser.new_context()

    def restrict(route):
        if urlsplit(route.request.url).netloc == host:
            route.continue_()
        else:
            off_origin.append(route.request.url)
            route.abort()

    owner.route("**/*", restrict)
    stranger.route("**/*", restrict)
    page = owner.new_page()
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(15_000)
    baseline = upload(page, base, SOURCE)
    revision = upload(page, base, SOURCE.replace(b"'<green>'", b"'<blue>'"), prior_revision=baseline)
    root = f"{base}/view_graph/{revision}"
    artifact = f"{base}/uploads/user_upload/{revision}/instructions.json"
    instructions = page.request.get(artifact)
    assert instructions.status == 200
    variant = next(scope for scope in instructions.json()["scopes"] if scope["name"] == "canopy")
    function_url = f"{root}/{variant['id']}"

    for address in (root, root + "/-1", function_url):
        assert page.goto(address).status == 200
        assert_renderer(page, renderer)
    with page.expect_popup() as opened:
        page.locator("a[href*='/view_individual_graph?']").first.click()
    standalone = opened.value
    assert_renderer(standalone, renderer)
    standalone.close()

    page.locator("a[data-source-kind='call']").first.click()
    expect(page.locator("#source-excerpt")).to_have_text("willow")
    page.goto(function_url)
    page.locator("#revision-review-link").click()
    form = page.locator("#analyst-note-form")
    form.locator("[name='note']").fill("Keep the source evidence attached.")
    with page.expect_response(lambda response: urlsplit(response.url).path.endswith("/notes")
                              and response.request.method == "POST") as note_response:
        form.get_by_role("button", name="Save note", exact=True).click()
    assert note_response.value.status == 303
    expect(page.locator("#analyst-notes")).to_contain_text("Keep the source evidence attached.")
    compare = base + f"/review/{revision}/compare?" + urlencode({"baseline": baseline})
    assert page.goto(compare).status == 200
    expect(page.locator("#revision-comparison")).to_contain_text("willow")

    outsider = stranger.new_page()
    outsider.goto(base + "/")
    session_token = outsider.locator("meta[name='codevisor-request-token']").get_attribute("content")
    assert session_token
    headers = {"X-Codevisor-Request-Token": session_token}
    assert outsider.request.get(artifact).status == 403
    assert outsider.request.post(root + "/regenerate", headers=headers).status == 403
    assert outsider.request.get(compare).status == 403
    assert page.request.get(root + "/regenerate").status == 405
    if isolated:
        page.goto(base + "/")
        token = page.locator("meta[name='codevisor-request-token']").get_attribute("content")
        blocked = page.request.post(root + "/regenerate", headers={"X-Codevisor-Request-Token": token})
        assert blocked.status == 409

    page.goto(base + "/classic")
    delete_form = page.locator(f"form[action='/delete_file/{revision}']")
    with page.expect_response(lambda response: urlsplit(response.url).path == f"/delete_file/{revision}"
                              and response.request.method == "POST") as removed:
        delete_form.get_by_role("button", name="Delete").click()
    assert removed.value.status in {302, 303}
    assert page.request.get(artifact).status == 403
    assert page.request.get(f"{base}/uploads/user_upload/{baseline}/instructions.json").status == 200
    assert not off_origin, off_origin
    assert not errors, errors
    outsider.close()
    stranger.close()
    owner.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url", help="Disposable workstation URL, including its loopback port")
    parser.add_argument("--renderer", required=True, choices=("dotgraph", "python_viz"))
    parser.add_argument("--chrome-channel", default="chrome")
    parser.add_argument("--isolated", action="store_true", help="Expect web-worker render separation")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    if urlsplit(base).hostname not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("Use a disposable loopback deployment.")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=args.chrome_channel, headless=True)
        try:
            verify(browser, base, args.renderer, isolated=args.isolated)
            print(f"Chromium {browser.version}, {args.renderer}: upload, resubmit, three graph views, "
                  "standalone renderer, source link, note, comparison, delete, and owner isolation passed offline.")
        finally:
            browser.close()


if __name__ == "__main__":
    main()
