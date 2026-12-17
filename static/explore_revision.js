(() => {
    "use strict";

    const root = document.querySelector(".explore[data-revision]");
    const button = document.querySelector("[data-pin-button]");
    const list = document.querySelector("[data-pin-list]");
    const empty = document.querySelector("[data-pin-empty]");
    if (!root || !list || !empty) return;

    const key = `codevisor-explore-pins:${root.dataset.revision}`;
    const readPins = () => {
        try {
            const parsed = JSON.parse(window.localStorage.getItem(key) || "[]");
            return Array.isArray(parsed) ? parsed.filter((item) => item && typeof item.id === "string") : [];
        } catch (_) {
            return [];
        }
    };
    const savePins = (pins) => {
        try { window.localStorage.setItem(key, JSON.stringify(pins)); } catch (_) { /* Storage may be disabled. */ }
    };
    const render = () => {
        const pins = readPins();
        list.replaceChildren();
        empty.hidden = pins.length > 0;
        for (const pin of pins) {
            const item = document.createElement("li");
            const link = document.createElement("a");
            const url = new URL(window.location.href);
            url.searchParams.set("scope", pin.id);
            url.searchParams.delete("incoming_page");
            url.searchParams.delete("outgoing_page");
            url.hash = "";
            link.href = url.toString();
            link.textContent = `${pin.name || "Scope"} · ${pin.path || ""}${pin.line ? `:${pin.line}` : ""}`;
            const remove = document.createElement("button");
            remove.type = "button";
            remove.className = "pin-remove";
            remove.textContent = "Remove";
            remove.setAttribute("aria-label", `Remove pin ${pin.name || "scope"}`);
            remove.addEventListener("click", () => {
                savePins(readPins().filter((candidate) => candidate.id !== pin.id));
                render();
            });
            item.append(link, remove);
            list.append(item);
        }
        if (button) button.textContent = pins.some((pin) => pin.id === button.dataset.scopeId) ? "Pinned" : "Pin scope";
    };

    if (button) button.addEventListener("click", () => {
        const id = button.dataset.scopeId;
        let pins = readPins();
        if (pins.some((pin) => pin.id === id)) {
            pins = pins.filter((pin) => pin.id !== id);
        } else {
            pins.unshift({ id, name: button.dataset.scopeName, path: button.dataset.scopePath, line: button.dataset.scopeLine });
            pins = pins.slice(0, 30);
        }
        savePins(pins);
        render();
    });
    render();
})();
