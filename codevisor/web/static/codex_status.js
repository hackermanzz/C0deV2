// A user can open the upload form before a model account is connected in the accounts service.
import {setModels} from "./model_picker.js";

const providers = [
    {attribute: "codexStatus", value: "codex", message: "Codex connected through ChatGPT. Select one of its models above to use it for this revision.", name: "Codex"},
    {attribute: "claudeStatus", value: "claude_code", message: "Claude connected through Claude Code. Select one of its models above to use it for this revision.", name: "Claude"},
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
                const {models, retry} = await response.json();
                if (models.length) {
                    setModels(item.value, models);
                    for (const help of item.waiting) {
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
