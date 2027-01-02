// Run against a disposable loopback instance. All revisions stay inside that instance.
const assert = require("node:assert/strict");
const { chromium } = require("playwright");

async function check(browser) {
    const base = new URL(process.argv[2]);
    assert.equal(base.hostname, "127.0.0.1");
    const owner = await browser.newContext({viewport: {width: 1376, height: 850}});
    const page = await owner.newPage();
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    page.setDefaultTimeout(12000);
    await owner.route("**/*", route => new URL(route.request().url()).origin === base.origin
        ? route.continue() : route.abort());
    async function sample() {
        await page.goto(base.href + "#new-review");
        await page.locator("#open-sample").click();
        await page.waitForURL("**/studio/*");
        return page.url().split("?")[0];
    }
    const earlier = await sample();
    const other = await sample();
    assert.notEqual(earlier, other);
    await page.goto(earlier + "?view=findings");
    await page.getByRole("button", {name: "Settings"}).click();
    await page.locator("#palette").selectOption("slate");
    await page.locator("#settings [data-close]").click();
    if (!await page.locator("#finding-list .file-link").first().isVisible()) await page.locator("#finding-list summary").first().click();
    await page.locator("#finding-list .file-link").first().click();
    await page.locator("#finding-list .finding-title").first().click();
    const panel = page.locator("#finding-evidence");
    const form = panel.locator("form");
    await panel.locator(".add-evidence summary").click();
    await form.locator("[name=note]").fill("Checked the greeting layout.");
    await form.locator("[name=versions]").fill("Sample 2");
    await form.locator("[name=result]").selectOption("passed");
    await form.locator("[name=reference]").fill("Layout QA 5");
    await page.locator("#finding-detail [data-key=o]").click();
    await page.locator(".code mark").first().waitFor();
    await page.goBack();
    assert.equal(await form.locator("[name=note]").inputValue(), "Checked the greeting layout.");
    await form.locator("button").click();
    await panel.locator(".observation").waitFor();
    assert.match(await panel.innerText(), /Under review[\s\S]*Passed · Layout QA 5/);
    await page.setViewportSize({width: 390, height: 844});
    assert.equal(await page.locator("html").getAttribute("data-theme"), "slate");
    await panel.locator(".add-evidence summary").click();
    await form.locator("[name=decision]").selectOption("fixed");
    await form.locator("[name=revision]").selectOption({index: 1});
    await form.locator("[name=note]").fill("Owner recorded the new layout.");
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await form.locator("button").click();
    await panel.getByText("Earlier entries (1)").click();
    assert.equal(await panel.locator(".observation").count(), 2);
    assert.equal(new URL(await panel.locator("a").getAttribute("href"), base).pathname, new URL(other).pathname);
    const stranger = await browser.newContext();
    assert.equal((await stranger.request.get(page.url())).status(), 403);
    assert.deepEqual(errors, []);
    console.log(browser.version(), "Two entries, draft, fix link, mobile layout and owner isolation passed.");
}

(async () => {
    const browser = await chromium.launch({channel: "chrome"});
    try { await check(browser); } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
