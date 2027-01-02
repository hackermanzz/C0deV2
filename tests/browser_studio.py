"""Exercise the default Studio workspace and the opt-in classic diagrams in Chrome."""

import argparse
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def verify(browser, base, screenshots, local=False):
    owner = browser.new_context(viewport={"width": 1376, "height": 850})
    stranger = browser.new_context()
    page = owner.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(20000)
    revisions = []

    def capture(view):
        if screenshots:
            screenshots.mkdir(exist_ok=True, parents=True)
            page.screenshot(path=screenshots / f"studio-{view}.png", full_page=True, animations="disabled")

    def open_view(view):
        if view not in ("Source", "Notes", "Findings"):
            page.locator(".more summary").click()
        page.get_by_role("link", name=view, exact=True).click()
        expect(page.locator(".tabs [aria-current]")).to_have_text(view)

    def set_theme(name):
        page.get_by_role("button", name="Settings").click()
        page.locator("#palette").select_option(name)
        page.locator("#settings [data-close]").click()

    def complete():
        page.wait_for_url("**/studio/*")
        revisions.append(urlsplit(page.url).path.split("/")[-1])
        assert stranger.request.get(page.url).status == 403
        expect(page.locator(".work")).to_have_attribute("data-mode", "findings")
        expect(page.locator(".inspector")).to_be_hidden()
        capture("list" if len(revisions) == 1 else "resubmitted")
        page.set_viewport_size({"width": 320, "height": 740})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.set_viewport_size({"width": 1376, "height": 850})
        if page.locator("#finding-list .file-link").count():
            if not page.locator("#finding-list .file-link").first.is_visible():  # the only type starts open
                page.locator("#finding-list summary").first.click()
            page.locator("#finding-list .file-link").first.click()
            page.locator("#finding-list .finding-title").first.click()
            expect(page.locator(".detail-sheet:not(.site-sheet)")).to_be_visible()
            capture("drawer")
            page.keyboard.press("Escape")
            expect(page.locator(".detail-sheet:not(.site-sheet)")).to_have_count(0)
        open_view("Source")
        expect(page.locator("mark")).to_be_visible()

    try:
        page.goto(base + "/")
        token = page.locator('meta[name="codevisor-request-token"]').get_attribute("content")
        expect(page.locator("#palette")).to_have_value("sage")
        capture("home")
        page.get_by_role("button", name="Open sample").click()
        complete()
        expect(page.locator("mark")).to_have_text("$_SERVER['HTTP_X_NAME']")
        expect(page.locator(".inspector h2")).to_have_text("greeting")
        expect(page.locator(".code")).to_contain_text("return welcome($name);")
        page.get_by_role("button", name="Wrap").click()
        expect(page.locator("#wrap")).to_have_attribute("aria-pressed", "true")
        for view in ("Source", "Blocks", "Calls"):
            open_view(view)
            expect(page.locator(".inspector h2")).to_have_text("greeting")
            expect(page.locator(".tabs [aria-current]")).to_have_text(view)
            assert not page.locator("object,iframe,canvas").count()
            capture(view.lower())
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size({"width": 1376, "height": 850})
        expect(page.locator(".neighbor")).to_have_text(["home", "welcome"])
        page.get_by_role("link", name="Call site · L5").click()
        expect(page.locator("mark")).to_have_text("welcome")
        open_view("Blocks")
        expect(page.locator(".origin")).to_contain_text("return welcome($name);")
        page.get_by_role("link", name="Entry block").click()
        expect(page.locator(".branch-tag")).to_have_text(["From 0 · True", "From 0 · False"])
        page.locator(".branch a").last.click()
        page.get_by_role("link", name="View in source").click()
        expect(page.locator("mark")).to_contain_text("Hello, guest")
        open_view("Flow")
        expect(page.locator(".guide .notice")).to_contain_text("No recorded path matched")
        expect(page.locator("mark")).to_contain_text("$_GET")
        page.locator(".steps a").last.click()
        expect(page.locator("mark")).to_contain_text("echo $title")
        capture("flow")
        page.get_by_label("Review note", exact=True).fill("Check the title format.")
        page.get_by_role("button", name="Save note").click()
        expect(page.locator(".saved-notes")).to_contain_text("Check the title format.")
        expect(page.locator("mark")).to_contain_text("echo $title")
        set_theme("slate")
        open_view("Matrix")
        expect(page.locator("#palette")).to_have_value("slate")
        expect(page.locator("html")).to_have_attribute("data-theme", "slate")
        page.locator(".cell.known").click()
        expect(page.locator("#sites article")).to_have_count(2)
        expect(page.locator("#sites")).to_contain_text("Greeting.php:5")
        capture("matrix")
        for tab in ("Source", "Blocks", "Calls", "Flow", "Matrix"):
            open_view(tab)
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size({"width": 1376, "height": 850})
        set_theme("sage")
        open_view("Source")
        page.get_by_role("searchbox").fill("welcome")
        page.get_by_role("searchbox").press("Enter")
        expect(page.locator(".tree-row").filter(has_text="welcome")).to_have_count(1)
        page.locator(".tree-row").filter(has_text="welcome").click()
        expect(page.locator(".inspector h2")).to_have_text("welcome")

        open_view("Notes")
        expect(page.locator(".notebook article")).to_contain_text("Check the title format.")
        page.get_by_label("Project notebook").fill("Confirm the updated greeting.")
        page.get_by_role("button", name="Save notebook").click()
        expect(page.locator(".note-save small")).to_have_text("Saved")
        page.goto(base + "/")
        expect(page.get_by_label("Project notebook")).to_have_value("Confirm the updated greeting.")
        reopened = owner.new_page()
        reopened.goto(base + "/studio")
        expect(reopened.get_by_label("Project notebook")).to_have_value("Confirm the updated greeting.")
        reopened.close()
        capture("notes")
        page.locator(".switch-project").click()
        expect(page.locator("#project-picker[open] a[data-project]")).to_have_count(1)
        page.keyboard.press("Escape")
        page.get_by_role("button", name="New review").click()
        expect(page.locator("#new-review")).to_be_visible()
        page.keyboard.press("Escape")
        page.goto(base + "/#projects")
        page.get_by_role("link", name="Resubmit", exact=True).click()
        expect(page.get_by_role("heading", name="Submit a new revision")).to_be_visible()
        page.locator("#project-file").set_input_files({
            "name": "Owned.php", "mimeType": "text/plain",
            "buffer": b"<?php\nfunction readTone() {\n    return $_GET['tone'];\n}\n",
        })
        page.locator("#studio-model").select_option("off")
        page.get_by_role("checkbox").check()
        page.get_by_role("button", name="Analyze project").click()
        complete()
        expect(page.locator("mark")).to_have_text("$_GET")
        page.get_by_role("link", name="Classic graph").click()
        expect(page.locator("object#svgFrame")).to_be_visible()
        page.goto(base + "/#projects")
        expect(page.locator(".project:has([data-project])")).to_have_count(2)
        page.once("dialog", lambda dialog: dialog.accept())
        page.locator(".project").filter(has_text="Owned").get_by_role("button", name="Delete").click()
        expect(page.locator(".project:has([data-project])")).to_have_count(1)
        assert owner.request.get(f"{base}/studio/{revisions[-1]}").status == 403
        revisions.pop()
        if local:
            page.get_by_role("button", name="New review").click()
            page.locator("#project-file").set_input_files({
                "name": "Draft.php", "mimeType": "text/plain",
                "buffer": b"<?php\n$label = $_SERVER['HTTP_X_LABEL'];\n$body = file_get_contents('php://input');\n",
            })
            page.locator("#studio-model").select_option("local")
            page.get_by_role("button", name="Analyze project").click()
            complete()
            pending = page.locator("[data-model-status]").count()
            draft = page.get_by_label("Review note", exact=True)
            draft.fill("Confirm label formatting.")
            expect(page.locator("#model-panel")).to_contain_text("verified", timeout=90000)
            expect(draft).to_have_value("Confirm label formatting.")
            expect(page.locator("mark")).to_have_text("$_SERVER['HTTP_X_LABEL']")
            print(f"Local review verified, draft preserved. Observed pending state: {bool(pending)}")
        assert not errors, errors
        print(f"Chrome {browser.version}: Studio navigation, review dialog, notebook, code notes, resume,"
              " themes, mobile widths, search, owner isolation and classic SVG resubmit passed.")
    finally:
        for name in revisions:
            reply = owner.request.post(f"{base}/delete_file/{name}", headers={"X-Codevisor-Request-Token": token},
                                       max_redirects=0)
            assert reply.status in (302, 303)
        owner.close()
        stranger.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--screenshots", type=Path)
    parser.add_argument("--local", action="store_true", help="Also test a configured local model")
    args = parser.parse_args()
    if urlsplit(args.url).hostname not in ("localhost", "127.0.0.1", "::1"):
        parser.error("Use a loopback test deployment")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        verify(browser, args.url.rstrip("/"), args.screenshots, args.local)
        browser.close()
