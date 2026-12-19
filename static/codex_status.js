// A user can open the upload form before a model account is connected in the accounts service.
const providers = [
    {attribute: "codexStatus", value: "codex", label: "Codex (ChatGPT)", message: "Codex connected through ChatGPT. Select it above to use it for this revision.", name: "Codex"},
    {attribute: "claudeOpusStatus", value: "claude_code_opus", label: "Claude Opus (Claude Code)", message: "Claude Opus connected through Claude Code. Select it above to use it for this revision.", name: "Claude Opus"},
    {attribute: "claudeStatus", value: "claude_code", label: "Claude (Claude Code)", message: "Claude connected through Claude Code. Select it above to use it for this revision.", name: "Claude"},
];
const watched = providers.map(item => ({...item, waiting: Array.from(document.querySelectorAll("details[data-" + item.attribute.replace(/[A-Z]/g, c => "-" + c.toLowerCase()) + "]"))}))
    .filter(item => item.waiting.length);
let delay = 1000;

async function refresh() {
    if (!document.hidden) {
        for (const item of watched) {
            if (!item.waiting.length) continue;
            try {
                const response = await fetch(item.waiting[0].dataset[item.attribute]);
                if (!response.ok) throw new Error();
                const {model, retry} = await response.json();
                if (model) {
                    for (const help of item.waiting) {
                        const option = help.parentElement.querySelector('option[value="' + item.value + '"]');
                        option.textContent = item.label + " · " + model;
                        option.disabled = false;
                        const message = document.createElement("small");
                        message.role = "status";
                        message.textContent = item.message;
                        help.replaceWith(message);
                    }
                    item.waiting = [];
                } else if (!retry) {
                    for (const help of item.waiting) {
                        help.querySelector("summary").textContent = item.name + " needs the providers service";
                    }
                    item.waiting = [];
                }
            } catch {
                // The web service itself may still be restarting.
            }
        }
    }
    if (watched.some(item => item.waiting.length)) {
        delay = Math.min(delay * 2, 15000);
        setTimeout(refresh, delay);
    }
}

if (watched.length) setTimeout(refresh, delay);
