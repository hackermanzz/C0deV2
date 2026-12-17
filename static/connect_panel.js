// Show live connection state for each account and let the user copy host commands.
const rows = Array.from(document.querySelectorAll("#connect-accounts [data-connect-status]"));

for (const button of document.querySelectorAll("#connect-accounts [data-copy]")) {
    button.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(button.dataset.copy);
            button.textContent = "Copied";
        } catch {
            button.textContent = "Select and copy";
        }
        setTimeout(() => { button.textContent = "Copy"; }, 2000);
    });
}

function render(row, model) {
    const state = row.querySelector(".connect-state");
    state.dataset.state = model ? "connected" : "waiting";
    state.textContent = model ? "Connected · " + model : "Not connected";
    if (model) row.open = false;
}

let delay = 2000;
async function refresh() {
    if (!document.hidden) {
        for (const row of rows) {
            try {
                const response = await fetch(row.dataset.connectStatus);
                if (!response.ok) throw new Error();
                const {model} = await response.json();
                const connected = row.querySelector(".connect-state").dataset.state === "connected";
                if (Boolean(model) !== connected) render(row, model);
            } catch {
                // The web service may be restarting; the next poll retries.
            }
        }
    }
    delay = Math.min(delay * 1.5, 15000);
    setTimeout(refresh, delay);
}

if (rows.length) setTimeout(refresh, delay);
