"""Select a source token in Studio and inspect references on a generated PHP ZIP."""

import argparse
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright


def verify(browser, base, local, shots):
    stream = BytesIO()
    with ZipFile(stream, "w") as bundle:
        bundle.writestr("Pages/Contact.php", """<?php
function contactCard() {
    $address = $_POST['email'];
    $copy = $address;
    $caption = Contact::clean($copy);
    showCaption($caption);
    $étiquette = 'Caption';
    echo "$étiquette and {$étiquette}";
}
""")
        bundle.writestr("Lib/Contact.php", """<?php
class Contact {
    public static function clean($value) {
        return filter_var($value, FILTER_SANITIZE_EMAIL);
    }
}
""")
        bundle.writestr("View/Card.php", """<?php
function showCaption($label) {
    echo $label;
}
""")
    owner = browser.new_context(viewport={"width": 1376, "height": 850})
    other = browser.new_context()
    page = owner.new_page()
    page.set_default_timeout(12000)
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(base + "/")
    token = page.locator("meta[name=codevisor-request-token]").get_attribute("content")
    page.locator("#project-file").set_input_files(dict(name="Contact.zip", mimeType="application/zip",
                                                      buffer=stream.getvalue()))
    page.locator("#studio-model").select_option("local" if local else "off")
    page.get_by_role("button", name="Analyze project").click()
    page.wait_for_url("**/studio/*", timeout=30000)
    revision = urlsplit(page.url).path.split("/")[-1]
    try:
        page.locator(".tabs").get_by_role("link", name="Source", exact=True).click()
        if shots:
            shots.mkdir(parents=True, exist_ok=True)
        expect(page.locator(".handling-status")).to_have_text("Filter observed")
        expect(page.locator(".handling")).to_contain_text("Project wrapper")
        expect(page.locator(".handling")).to_contain_text("Result assigned to $caption")
        source = page.locator(".code")
        source.locator(".active [data-variable]").first.evaluate("""e => {
            const r = document.createRange();
            r.selectNodeContents(e);
            const selection = window.getSelection();
            selection.removeAllRanges();
            selection.addRange(r);
        }""")
        expect(page.locator(".trace-hint")).to_contain_text("Selected $address")
        if shots:
            page.screenshot(path=shots / "variable.png")
        page.get_by_role("button", name="Trace variable").click()
        graph = page.locator(".trace-card")
        expect(graph.locator("mark")).to_have_text(["$address", "$address", "$copy", "$copy", "$value", "$value",
                                                    "$caption", "$caption", "$label", "$label"])
        expect(graph.last).to_contain_text("source/View/Card.php:3")
        if local:
            reviews = page.locator(".trace-control [data-control-review]")
            print("Before completion:", reviews.all_text_contents())
            first_card = graph.first.element_handle()
            draft = page.get_by_role("textbox", name="Review note")
            draft.fill("Check the printed caption")
            expect(reviews).to_have_count(2)
            for label in reviews.all():
                expect(label).to_contain_text("AI pattern review", timeout=90000)
            assert first_card.evaluate("card => card.isConnected")
            expect(draft).to_have_value("Check the printed caption")
        page.go_back()
        selected = source.locator('[data-variable][aria-pressed="true"]')
        expect(selected).to_have_text("$address")
        if local:
            expect(page.locator(".handling [data-control-review]")).to_contain_text("AI pattern review")
        repeated = source.locator("[data-variable]").filter(has_text="$étiquette")
        expect(repeated).to_have_count(3)
        repeated.last.evaluate("""token => {
            getSelection().setBaseAndExtent(token.firstChild, 1, token.firstChild, 4);
        }""")
        expect(page.locator("#trace-variable")).to_be_disabled()
        repeated.evaluate_all("""tokens => {
            getSelection().setBaseAndExtent(tokens[1].firstChild, 0, tokens[2].firstChild, 3);
        }""")
        expect(page.locator("#trace-variable")).to_be_disabled()
        repeated.last.evaluate("""token => {
            getSelection().setBaseAndExtent(token.firstChild, 1, token.firstChild, token.textContent.length);
        }""")
        expect(selected).to_have_text("$étiquette")
        occurrence = repeated.last.get_attribute("data-variable")
        expect(selected).to_have_attribute("data-variable", occurrence)
        page.locator("#trace-variable").click()
        expect(graph.locator("mark")).to_have_text(["$étiquette"])
        assert "variable=" + occurrence in page.url
        page.go_back()
        expect(selected).to_have_attribute("data-variable", occurrence)
        source.locator(".active [data-variable]").first.click()
        page.locator("#trace-variable").click()
        expect(graph).to_have_count(10)
        observations = page.locator(".trace-control")
        expect(observations).to_have_count(2)
        expect(observations.first).to_contain_text("Result assigned to $caption")
        expect(observations.last).to_contain_text("Result returned")
        observations.first.get_by_role("link").click()
        expect(source.locator("mark")).to_have_text("Contact::clean")
        if local:
            expect(page.locator(".evidence [data-control-review]")).to_contain_text("AI pattern review")
        page.go_back()
        expect(graph).to_have_count(10)
        assert other.request.get(page.url).status == 403
        if shots:
            page.screenshot(path=shots / "references.png")
        graph.last.click()
        expect(source.locator("mark")).to_have_text("$label")
        expect(source.locator(".active")).to_contain_text("echo $label")
        page.go_back()
        expect(graph).to_have_count(10)
        page.locator(".more summary").click()
        page.get_by_role("link", name="Security", exact=True).click()
        expect(page.locator(".control-row")).to_have_count(2)
        expect(page.locator(".wrapper-link")).to_contain_text("Contact::clean")
        if local:
            expect(page.locator("#control-summary")).to_contain_text("2 of 2", timeout=90000)
            print(page.locator("#control-list").inner_text())
        if shots:
            page.screenshot(path=shots / "catalog.png")
        page.locator(".wrapper-link").click()
        expect(source.locator("mark")).to_have_text("clean")
        source.locator("[data-variable]").first.press("Enter")
        expect(page.locator("#trace-variable")).to_be_focused()
        page.keyboard.press("Enter")
        expect(graph.first).to_contain_text("$value")
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert not errors, errors
        print(f"Chrome {browser.version}: three-file reference graph, label, source, keyboard and catalog passed.")
    finally:
        result = owner.request.post(base + "/delete_file/" + revision, max_redirects=0,
                                    headers={"X-Codevisor-Request-Token": token})
        assert result.status in {302, 303}
        owner.close()
        other.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--local", action="store_true")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    if urlsplit(args.url).hostname not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("Use a loopback deployment")
    with sync_playwright() as pw:
        verify(pw.chromium.launch(channel="chrome"), args.url.rstrip("/"), args.local, args.screenshots)
