// The provider CLIs perform authentication. Never persist prompts or codes in browser storage.
const panel = document.getElementById("connect-accounts");
const setup = panel?.querySelector("[data-connect-setup]");
const rows = panel ? Array.from(panel.querySelectorAll("[data-account]")) : [];
const BUSY = new Set(["starting", "signing_in", "verifying", "busy"]);
const error = panel?.querySelector("[data-connect-error]");
let version = 0;
let fast = 0;

function show(row, state, models, connector, login) {
    const label = row.querySelector(".connect-state");
    const button = row.querySelector("[data-connect-action]");
    const help = row.querySelector("[data-connect-help]");
    let text = "Not connected", action = "Connect", disabled = !connector, hint = "";
    // The broker keeps advertising a model for a few seconds after its stream closes.
    const leaving = Number(row.dataset.leaving || 0);
    if (leaving && (!models.length || state !== "off" || Date.now() > leaving)) delete row.dataset.leaving;
    if (row.dataset.leaving && models.length) {
        text = "Disconnecting\u2026";
        action = "Disconnecting\u2026";
        disabled = true;
    } else if (models.length) {
        text = "Connected \u00b7 " + models.join(", ");
        action = "Disconnect";
        disabled = !connector;
    } else if (state === "on") {
        text = "Connecting\u2026";
        action = "Disconnect";
    } else if (state === "starting") {
        text = "Checking sign-in\u2026";
        action = row.querySelector("[data-login]") ? "Cancel" : "Connecting\u2026";
        disabled = action !== "Cancel";
    } else if (state === "busy") {
        text = "Sign-in in another browser";
        disabled = true;
    } else if (state === "verifying") {
        text = "Verifying code…";
        action = "Cancel";
    } else if (state === "signing_in") {
        text = "Waiting for sign-in";
        action = "Cancel";
        if (!row.querySelector("[data-login]")) hint = "Finish signing in in the browser tab or window that just opened. If nothing opened, check the taskbar.";
    } else if (state === "signed_out") {
        text = "Sign-in not completed";
        action = "Try again";
        hint = "The sign-in failed or expired. Start again to get a new link.";
    } else if (state === "needs_cli") {
        text = "Not installed";
        action = "Try again";
        hint = row.dataset.cli + " isn't installed on this computer yet. Install it once, then choose Try again.";
    }
    label.textContent = text;
    label.dataset.state = models.length ? "connected" : "waiting";
    button.textContent = action;
    button.disabled = disabled;
    button.dataset.op = models.length || state === "on" || action === "Cancel" ? "disconnect" : "connect";
    const box = row.querySelector("[data-login]");
    if (box) {
        const link = box.querySelector("[data-login-link]");
        const codex = row.dataset.account === "codex";
        const valid = state === "signing_in" && typeof login?.url === "string" && (codex
            ? login.url === "https://auth.openai.com/codex/device"
            : login.url.startsWith("https://claude.ai/oauth/authorize?"));
        box.hidden = !valid;
        if (valid) link.href = login.url;
        else link.removeAttribute("href");
        if (codex) box.querySelector("code").textContent = valid ? login.device_code : "";
        else if (box.dataset.attempt !== login?.attempt) box.querySelector("input").value = "";
        box.dataset.attempt = valid ? login.attempt : "";
    }
    help.hidden = !hint;
    help.replaceChildren(hint);
    if (state === "needs_cli" && !models.length) {
        const link = document.createElement("a");
        link.href = row.dataset.install;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = " Installation guide";
        help.append(link);
    }
    row.dataset.state = state;
}

// Keep the upload form's model choices in step. The option a user has selected is left alone;
// the server still rejects a model that is no longer available.
function syncPicker(providers) {
    for (const [provider, model] of Object.entries(providers || {})) {
        for (const option of document.querySelectorAll('select[name="review_provider"] option[value="' + provider + '"]')) {
            if (option.selected) continue;
            option.dataset.label ||= option.textContent.split(" \u00b7 ")[0].trim();
            option.disabled = !model;
            option.textContent = option.dataset.label + " \u00b7 " + (model || "Setup required");
        }
    }
}

function render(overview) {
    panel.dataset.connector = overview.connector ? "ready" : "missing";
    setup.hidden = overview.connector;
    for (const row of rows) {
        const account = overview.accounts?.[row.dataset.account] || {state: "off", models: []};
        show(row, account.state, account.models || [], overview.connector, account.login);
        syncPicker(account.providers);
    }
}

async function refresh() {
    const current = version;
    try {
        const response = await fetch(panel.dataset.statusUrl, {headers: {Accept: "application/json"}});
        if (response.ok) {
            const result = await response.json();
            if (current === version) render(result);
        }
    } catch {
        // The web service may be restarting; the next poll retries.
    }
}

async function act(row, button, fields) {
    const op = fields ? "code" : button.dataset.op || "connect";
    const url = panel.dataset.actionUrl.replace("ACCOUNT", row.dataset.account).replace("OP", op);
    button.disabled = true;
    error.textContent = "";
    version++;
    try {
        const headers = {"X-Codevisor-Request-Token": panel.dataset.token};
        if (fields) headers["Content-Type"] = "application/json";
        const response = await fetch(url, {method: "POST", headers, body: fields && JSON.stringify(fields)});
        if (!response.ok) throw new Error();
        const result = await response.json();
        version++;
        fast = 20;
        if (result.managed) {
            render(result);
            if (result.accounts[row.dataset.account].state === "starting") setTimeout(refresh, 1000);
            return;
        }
        // Show the request at once; the connector's own state replaces it within a few seconds.
        if (op === "disconnect") {
            row.dataset.leaving = String(Date.now() + 20000);
            show(row, "off", (row.querySelector(".connect-state").dataset.state === "connected") ? ["\u2026"] : [], true);
        } else {
            show(row, "starting", [], true);
        }
    } catch {
        button.disabled = false;
        error.textContent = fields ? "Could not submit this code. Check it or start sign-in again." : "Could not change this connection. Try again or reload Studio.";
        await refresh();
    }
}

function schedule() {
    const busy = rows.some(row => BUSY.has(row.dataset.state)) || panel.dataset.connector === "missing";
    const delay = fast-- > 0 || busy ? 1500 : 8000;
    setTimeout(async () => {
        if (!document.hidden) await refresh();
        schedule();
    }, delay);
}

if (panel) {
    for (const row of rows) {
        const button = row.querySelector("[data-connect-action]");
        button.addEventListener("click", () => act(row, button));
        row.querySelector("[data-return-code]")?.addEventListener("submit", async event => {
            event.preventDefault();
            const form = event.currentTarget;
            const submit = form.querySelector("button");
            const input = form.querySelector("input");
            const code = input.value.trim();
            input.value = "";
            await act(row, submit, {code, attempt: form.parentElement.dataset.attempt});
            submit.disabled = false;
        });
        const models = row.dataset.models ? row.dataset.models.split(", ") : [];
        show(row, row.dataset.state, models, panel.dataset.connector === "ready");
    }
    document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
    refresh().then(schedule);
}
