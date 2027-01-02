"""Exercise the tabs for open files in the Source view on a generated local revision."""

import argparse
import io
from urllib.parse import urlsplit
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright


def sample_archive():
    def source(name):
        return "<?php\n" + "".join(f"function {name}{i}() {{\n    return $_GET['{name}{i}'];\n}}\n" for i in range(150))

    data = io.BytesIO()
    with ZipFile(data, "w") as archive:
        archive.writestr("shop/index.php", source("shop"))
        archive.writestr("admin/index.php", source("admin"))
        archive.writestr("lib/db.php", source("db"))
    return data.getvalue()


def verify(browser, base):
    owner = browser.new_context(viewport={"width": 1376, "height": 800})
    page = owner.new_page()
    page.set_default_timeout(8000)
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(base + "/#new-review")
    token = page.locator("meta[name=codevisor-request-token]").get_attribute("content")
    page.locator("#project-file").set_input_files({
        "name": "Tabs.zip", "mimeType": "application/zip", "buffer": sample_archive()})
    page.locator("#studio-model").select_option("off")
    page.get_by_role("button", name="Analyze project").click()
    page.wait_for_url("**/studio/*view=findings", timeout=60000)
    name = urlsplit(page.url).path.split("/")[-1]
    tabs = page.locator(".source-tab a")
    current = page.locator(".source-tab [aria-current]")
    code = page.locator(".code")

    def open_scope(scope):
        page.get_by_role("searchbox").fill(scope)
        page.get_by_role("searchbox").press("Enter")
        page.wait_for_url(f"**q={scope}*")
        page.locator(".scopes .tree-row").filter(has_text=scope).first.click()
        expect(page.locator(".inspector h2")).to_have_text(scope)

    def scroll(top):
        code.evaluate("(el, top) => el.scrollTop = top", top)

    def expect_scroll(top):
        page.wait_for_function("top => Math.abs(document.querySelector('.code').scrollTop - top) < 2", arg=top)

    def source_link():
        return page.locator(".studio-bar .tabs").get_by_role("link", name="Source", exact=True)

    try:
        page.goto(f"{base}/studio/{name}?view=source&q=shop140")
        expect(page.locator(".inspector h2")).to_have_text("shop140")
        expect(tabs).to_have_count(1)
        expect(page.locator("[data-close-tab]")).to_have_count(0)
        scroll(1234)

        # A search for another file does not move the open file.
        page.get_by_role("searchbox").fill("db")
        page.get_by_role("searchbox").press("Enter")
        page.wait_for_url("**q=db*")
        expect_scroll(1234)
        page.get_by_text("Next scopes").click()
        page.wait_for_url("**page=2*")
        expect_scroll(1234)

        # Another file opens its own tab. The first file keeps its position.
        open_scope("db20")
        expect(tabs).to_have_text(["index.php", "db.php"])
        expect(current).to_have_text("db.php")
        scroll(345)
        tabs.first.click()
        expect(current).to_have_text("index.php")
        expect(current).to_be_focused()
        expect_scroll(1234)
        tabs.last.click()
        expect(current).to_have_text("db.php")
        expect_scroll(345)

        # Another place in an open file uses the same tab.
        open_scope("db120")
        expect(tabs).to_have_count(2)
        expect(code.locator(".active")).to_be_in_viewport()

        # Files with the same name show their folder.
        open_scope("admin5")
        expect(tabs).to_have_count(3)
        expect(tabs.filter(has_text="index.php").locator("small")).to_have_count(2)
        scroll(456)

        # Back keeps the position of the file that it leaves.
        page.go_back()
        expect(current).to_have_text("db.php")
        tabs.filter(has_text="admin").click()
        expect_scroll(456)

        # Findings, Notes and a reload come back to the same file and position.
        page.goto(f"{base}/studio/{name}?view=findings")
        source_link().click()
        expect(current).to_contain_text("admin")
        expect_scroll(456)
        page.goto(f"{base}/studio/{name}/notes")
        source_link().click()
        expect(current).to_contain_text("admin")
        expect_scroll(456)
        page.reload()
        expect(tabs).to_have_count(3)
        expect_scroll(456)

        # Full width stays on for the next tab.
        page.get_by_role("button", name="Full width").click()
        tabs.filter(has_text="shop").click()
        expect(current).to_contain_text("shop")
        expect(page.locator(".tree")).to_be_hidden()
        expect_scroll(1234)
        page.get_by_role("button", name="Show panels").click()

        page.set_viewport_size({"width": 375, "height": 800})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.set_viewport_size({"width": 1376, "height": 800})

        # Close a tab that is not shown, then the one that is shown.
        page.get_by_role("button", name="Close source/lib/db.php").click()
        expect(tabs).to_have_count(2)
        expect(current).to_contain_text("shop")
        page.get_by_role("button", name="Close source/shop/index.php").click()
        expect(tabs).to_have_text(["index.php"])
        expect(current).to_have_attribute("title", "source/admin/index.php")
        expect_scroll(456)
        expect(page.locator("[data-close-tab]")).to_have_count(0)

        # A saved link that no longer works leaves the list, so that Source does not fail again.
        key = f"source-tabs:/studio/{name}"
        page.goto(f"{base}/studio/{name}?view=findings")
        page.evaluate("""key => {
            const saved = JSON.parse(sessionStorage.getItem(key));
            saved.open[0].url = location.pathname + '?view=source&scope=999999';
            sessionStorage.setItem(key, JSON.stringify(saved));
        }""", key)
        page.reload()
        source_link().click()
        page.wait_for_url("**scope=999999")
        page.goto(f"{base}/studio/{name}?view=findings")
        source_link().click()
        expect(tabs).to_have_count(1)
        expect(code).to_be_visible()
        assert not errors, errors
        print(f"Chrome {browser.version}: source tabs, positions, Back, reload, close and mobile width passed.")
    finally:
        reply = owner.request.post(f"{base}/delete_file/{name}", headers={"X-Codevisor-Request-Token": token},
                                   max_redirects=0)
        assert reply.status in (302, 303)
        owner.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    args = parser.parse_args()
    if urlsplit(args.url).hostname not in ("localhost", "127.0.0.1", "::1"):
        parser.error("Use a loopback test deployment")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        verify(browser, args.url.rstrip("/"))
        browser.close()
