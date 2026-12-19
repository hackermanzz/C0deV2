"""Exercise long Studio lists and the input map on a generated local revision."""

import argparse
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def verify_live_map(owner, base, name):
    page = owner.new_page()
    url = f"{base}/explore/{name}/inputs?category=query&page=2&q=caption&scope_page=2"
    page.route(f"{base}/studio/{name}/model", lambda route: route.fulfill(status=503), times=1)
    page.goto(url)
    expect(page.locator(".input-map")).to_contain_text("is reviewing these markers")
    page.evaluate("window.originalMap = true")
    link = page.locator("#input-41 p a").first
    retry = page.get_by_role("button", name="Check again")
    expect(retry).to_be_visible()
    expect(link).to_be_visible()
    retry.click()
    link.focus()
    link.evaluate("a => a.scrollIntoView({block:'center'})")
    top = link.bounding_box()["y"]
    assert page.evaluate("scrollY > 0")
    expect(page.locator("#input-41 [data-control-review]")).to_contain_text("AI pattern review", timeout=90000)
    expect(page.locator("#input-41")).to_contain_text("Outside the model sample")
    expect(page.locator(".input-filters [aria-current]")).to_have_text("Query parameters · 48")
    expect(link).to_be_focused()
    assert page.url == url and page.evaluate("window.originalMap")
    assert abs(link.bounding_box()["y"] - top) < 2
    page.get_by_role("link", name="Previous markers").click()
    expect(page.locator("#input-1")).to_contain_text("Source ")
    print("Live input map kept page two, query, keyboard focus and marker position.")
    page.close()


def verify(browser, base, local=False):
    owner = browser.new_context(viewport={"width": 1280, "height": 720})
    page = owner.new_page()
    page.set_default_timeout(10000)
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(base + "/")
    token = page.locator("meta[name=codevisor-request-token]").get_attribute("content")
    fixture = "<?php\n" + "".join(
        f"function caption{i}() {{\n    $title = $_GET['label{i}'];\n    return htmlspecialchars($title);\n}}\n"
        for i in range(48))
    page.locator("#project-file").set_input_files({
        "name": "Reader.php", "mimeType": "text/plain", "buffer": fixture.encode()})
    page.locator("#studio-model").select_option("local" if local else "off")
    page.get_by_role("button", name="Analyze project").click()
    page.wait_for_url("**/studio/*", timeout=30000)
    name = urlsplit(page.url).path.split("/")[-1]
    try:
        page.locator(".tabs").get_by_role("link", name="Source", exact=True).click()
        if local:
            verify_live_map(owner, base, name)
        page.evaluate("window.sameReader = true")
        page.locator("#wrap").click()
        tree = page.locator(".tree")
        inputs = page.locator(".locations .tree-row")
        code = page.locator(".code")
        inputs.nth(17).evaluate("a => a.scrollIntoView({block:'center'})")
        offset = tree.evaluate("el => el.scrollTop")
        assert offset > 0
        inputs.nth(17).click()
        expect(code.locator(".active")).to_contain_text("label17")
        expect(code.locator(".active")).to_be_in_viewport()
        assert page.evaluate("window.sameReader && document.documentElement.scrollHeight <= innerHeight")
        assert tree.evaluate("el => el.scrollTop") == offset
        assert code.evaluate("el => el.scrollTop > 0 && parseFloat(getComputedStyle(el).fontSize) < 14")
        expect(page.locator("#wrap")).to_have_attribute("aria-pressed", "true")
        page.get_by_role("button", name="Full width").click()
        expect(tree).to_be_hidden()
        expect(page.locator(".inspector")).to_be_hidden()
        expect(code.locator(".active")).to_be_in_viewport()
        page.get_by_role("button", name="Show panels").click()
        assert tree.evaluate("el => el.scrollTop") == offset
        expect(page.locator(".handling")).to_contain_text("same variable in next statement")
        draft = page.get_by_label("Review note", exact=True)
        draft.fill("Check the caption.")
        inputs.nth(18).click()
        expect(code.locator(".active")).to_contain_text("label18")
        expect(draft).to_have_value("")
        page.go_back()
        expect(code.locator(".active")).to_contain_text("label17")
        expect(draft).to_have_value("Check the caption.")
        page.locator(".locations summary").click()
        search = page.get_by_role("searchbox")
        search.fill("caption")
        search.press("Enter")
        page.wait_for_url("**/*q=caption*")
        page.get_by_text("Next scopes").click()
        row = page.locator(".scopes .tree-row").nth(16)
        page.wait_for_url("**/*page=2*")
        row.evaluate("a => a.scrollIntoView({block:'center'})")
        offset = tree.evaluate("el => el.scrollTop")
        row.click()
        expect(row).to_have_attribute("aria-current", "location")
        assert page.evaluate("window.sameReader")
        assert offset > 0 and tree.evaluate("el => el.scrollTop") == offset
        expect(search).to_have_value("caption")
        assert not page.locator(".locations").evaluate("el => el.open")
        page.locator(".more summary").click()
        page.get_by_role("link", name="Input map", exact=True).click()
        page.get_by_role("link", name="Query parameters · 48").click()
        page.get_by_role("link", name="Next markers").click()
        link = page.get_by_role("link", name="Reader.php:163", exact=True)
        link.evaluate("a => a.scrollIntoView({block:'center'})")
        position = page.evaluate("scrollY")
        assert position > 0
        link.click()
        expect(code.locator(".active")).to_contain_text("label40")
        expect(code).to_contain_text("return htmlspecialchars($title);")
        expect(code.locator(".active")).to_be_in_viewport()
        expect(page.locator("#wrap")).to_have_attribute("aria-pressed", "true")
        expect(search).to_have_value("caption")
        page.locator(".more summary").click()
        page.get_by_role("link", name="Security", exact=True).click()
        page.get_by_text("Next calls").click()
        page.locator(".control-row").filter(has_text="Reader.php:164").click()
        expect(page.locator("mark")).to_have_text("htmlspecialchars")
        expect(code.locator(".active .number")).to_have_text("164")
        page.locator(".more summary").click()
        page.get_by_role("link", name="Back to input map").click()
        expect(page.locator(".input-filters [aria-current]")).to_have_text("Query parameters · 48")
        expect(link).to_be_in_viewport()
        assert abs(page.evaluate("scrollY") - position) < 2
        assert not errors, errors
        print(f"Chrome {browser.version}: reader positions, history, draft, search, filters, wrap and security links passed.")
    finally:
        reply = owner.request.post(f"{base}/delete_file/{name}", max_redirects=0,
                                   headers={"X-Codevisor-Request-Token": token})
        assert reply.status in (302, 303)
        owner.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--local", action="store_true", help="Check live input map updates with the local model")
    args = parser.parse_args()
    if urlsplit(args.url).hostname not in ("localhost", "127.0.0.1", "::1"):
        parser.error("Use a loopback deployment")
    with sync_playwright() as pw:
        verify(pw.chromium.launch(channel="chrome"), args.url.rstrip("/"), args.local)
