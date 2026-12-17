// Connect buttons for ChatGPT and Claude. The workstation connector does the sign-in; this page only asks.
const panel = document.getElementById("connect-accounts");
const setup = panel?.querySelector("[data-connect-setup]");
const rows = panel ? Array.from(panel.querySelectorAll("[data-account]")) : [];
const BUSY = new Set(["starting", "signing_in"]);
let fast = 0;

function show(row, state, models, connector) {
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
        disabled = false;  // a manual helper can serve a model without the connector
    } else if (state === "on") {
        text = "Connecting\u2026";
        action = "Disconnect";
    } else if (state === "starting") {
        text = "Checking sign-in\u2026";
        action = "Connecting\u2026";
        disabled = true;
    } else if (state === "signing_in") {
        text = "Waiting for sign-in";
        action = "Cancel";
        hint = "Finish signing in in the browser tab or window that just opened. If nothing opened, check the taskbar.";
    } else if (state === "signed_out") {
        text = "Sign-in not completed";
        action = "Try again";
    } else if (state === "needs_cli") {
        text = "Not installed";
        action = "Try again";
        hint = row.dataset.cli + " isn't installed on this computer yet. Install it once, then choose Try again.";
    }
    label.textContent = text;
    label.dataset.state = models.length ? "connected" : "waiting";
    button.textContent = action;
    button.disabled = disabled;
    button.dataset.op = models.length || state === "on" || state === "signing_in" ? "disconnect" : "connect";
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
        show(row, account.state, account.models || [], overview.connector);
        syncPicker(account.providers);
    }
}

async function refresh() {
    try {
        const response = await fetch(panel.dataset.statusUrl, {headers: {Accept: "application/json"}});
        if (response.ok) render(await response.json());
    } catch {
        // The web service may be restarting; the next poll retries.
    }
}

async function act(row, button) {
    const op = button.dataset.op || "connect";
    const url = panel.dataset.actionUrl.replace("ACCOUNT", row.dataset.account).replace("OP", op);
    button.disabled = true;
    try {
        const response = await fetch(url, {method: "POST", headers: {"X-Codevisor-Request-Token": panel.dataset.token}});
        if (response.status === 503) {
            render({connector: false, accounts: {}});
            return;
        }
        if (!response.ok) throw new Error();
        // Show the request at once; the connector's own state replaces it within a few seconds.
        if (op === "disconnect") {
            row.dataset.leaving = String(Date.now() + 20000);
            show(row, "off", (row.querySelector(".connect-state").dataset.state === "connected") ? ["\u2026"] : [], true);
        } else {
            show(row, "starting", [], true);
        }
        fast = 20;
    } catch {
        button.disabled = false;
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
        const models = row.dataset.models ? row.dataset.models.split(", ") : [];
        show(row, row.dataset.state, models, panel.dataset.connector === "ready");
    }
    schedule();
}
