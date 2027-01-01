"use strict";
/* The PoC editor: a textarea over a highlighted copy of its text. Script text and output only reach text nodes. */
(() => {
    const box = document.querySelector("#poc-editor");
    if (!box) return;
    const area = box.querySelector("textarea");
    const paint = box.querySelector(".editor-paint");
    const numbers = box.querySelector(".editor-numbers");
    const element = name => document.querySelector("#poc-" + name);
    const runButton = element("run"), saveButton = element("save"), resetButton = element("reset");
    const download = element("download"), discardButton = element("discard");
    const token = document.querySelector('meta[name="codevisor-request-token"]').content;
    const PATTERN = new RegExp([
        /(#[^\n]*)/,
        /("""[\s\S]*?(?:"""|$)|'''[\s\S]*?(?:'''|$)|"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?)/,
        /\b(False|None|True|and|as|assert|async|await|break|class|continue|def|del|elif|else|except|finally|for|from|global|if|import|in|is|lambda|nonlocal|not|or|pass|raise|return|try|while|with|yield)\b/,
        /\b(\d[\w.]*)/,
        /(\{\{[A-Z_]+\}\})/,
    ].map(part => part.source).join("|"), "g");
    const KINDS = ["comment", "string", "keyword", "number", "placeholder"];

    // Unsaved text stays in this browser, so a page change or the floating window does not lose it.
    const draftKey = "script-draft:" + new URL(box.dataset.url, location.href).pathname;

    let saved = area.value;
    let edited = box.dataset.edited === "true";
    let busy = false;
    let leave = false;
    let frame = 0;

    function span(kind, text) {
        const node = document.createElement("span");
        node.className = "py-" + kind;
        node.textContent = text;
        return node;
    }

    // A comment or string can hold placeholders, which keep their own colour.
    function token_nodes(kind, text) {
        if (kind !== "comment" && kind !== "string") return [span(kind, text)];
        return text.split(/(\{\{[A-Z_]+\}\})/).filter(Boolean).map(
            part => span(/^\{\{[A-Z_]+\}\}$/.test(part) ? "placeholder" : kind, part));
    }

    function highlight() {
        frame = 0;
        const text = area.value;
        const nodes = document.createDocumentFragment();
        let end = 0;
        for (const match of text.matchAll(PATTERN)) {
            nodes.append(text.slice(end, match.index));
            const kind = KINDS[match.slice(1).findIndex(group => group !== undefined)];
            nodes.append(...token_nodes(kind, match[0]));
            end = match.index + match[0].length;
        }
        nodes.append(text.slice(end) + "\n");
        paint.replaceChildren(nodes);
        const lines = text.split("\n").length;
        numbers.textContent = Array.from({length: lines}, (_, index) => index + 1).join("\n");
        numbers.style.minWidth = String(lines).length + 1 + "ch";
        follow();
    }

    function follow() {
        paint.style.transform = "translate(" + -area.scrollLeft + "px," + -area.scrollTop + "px)";
        numbers.style.transform = "translateY(" + -area.scrollTop + "px)";
    }

    function keepDraft() {
        try {
            if (area.value === saved) localStorage.removeItem(draftKey);
            else localStorage.setItem(draftKey, JSON.stringify({saved, text: area.value}));
            return true;
        } catch {
            return area.value === saved;
        }
    }

    function restoreDraft() {
        let draft = null;
        try { draft = JSON.parse(localStorage.getItem(draftKey)); } catch { /* Storage disabled. */ }
        if (typeof draft?.text !== "string" || draft.text === saved) return;
        area.value = draft.text;
        element("message").textContent = "Your unsaved text is back." +
            (draft.saved === saved ? "" : " The saved script changed after you wrote it.");
    }

    function state() {
        const dirty = area.value !== saved;
        element("unsaved").hidden = discardButton.hidden = !dirty;
        element("edited").hidden = !edited;
        runButton.disabled = busy || box.dataset.open !== "true";
        saveButton.disabled = resetButton.disabled = discardButton.disabled = busy;
        download.href = edited ? download.dataset.edit : download.dataset.generated;
    }

    function changed() {
        if (!frame) frame = requestAnimationFrame(highlight);
        keepDraft();
        state();
    }

    function show(answer) {
        element("message").textContent = answer.message || "";
        if (answer.exit_code === undefined && answer.output === undefined) return;
        element("result").textContent = answer.state_text || "";
        element("exit").textContent = answer.exit_code ?? "-";
        element("duration").textContent = answer.duration_ms == null ? "-" : (answer.duration_ms / 1000).toFixed(1) + " s";
        element("time").textContent = answer.time || "-";
        element("output").textContent = answer.output || "";
        box.dispatchEvent(new CustomEvent("requests", {detail: answer.requests || []}));  // request_list.js shows them
    }

    async function send(action) {
        if (busy) return false;
        busy = true;
        state();
        element("message").textContent = action === "run" ? "Running the script…" : "Saving…";
        const sent = area.value;
        let answer;
        try {
            const response = await fetch(box.dataset.url, {
                method: "POST",
                headers: {"X-Codevisor-Request-Token": token},
                body: new URLSearchParams({action, script: sent}),
            });
            const type = response.headers.get("Content-Type") || "";
            answer = type.startsWith("application/json") ? await response.json() : {
                ok: false,
                message: response.status === 413 ? "The script is too large."
                    : "Studio refused the request (HTTP " + response.status + "). Reload the page.",
            };
        } catch {
            answer = {ok: false, message: "Studio did not answer. Your text is still in the editor."};
        }
        busy = false;
        if (answer.saved) {
            saved = sent;
            edited = Boolean(answer.edited);
            element("outdated").hidden = !answer.outdated;
        }
        if (answer.ok && typeof answer.script === "string") {
            area.value = saved = answer.script;
        }
        show(answer);
        changed();
        return Boolean(answer.ok);
    }

    // insertText keeps the undo history of the browser.
    function replace(start, end, text) {
        area.setSelectionRange(start, end);
        if (!document.execCommand(text ? "insertText" : "delete", false, text)) {
            area.setRangeText(text, start, end, "end");
            changed();
        }
    }

    function indent(back) {
        const start = area.selectionStart, end = area.selectionEnd;
        const first = area.value.lastIndexOf("\n", start - 1) + 1;
        if (!back && !area.value.slice(start, end).includes("\n")) {
            replace(start, end, "    ");
            return;
        }
        const block = area.value.slice(first, end);
        const next = back ? block.replace(/^ {1,4}/gm, "") : block.replace(/^(?=.)/gm, "    ");
        if (next === block) return;
        replace(first, end, next);
        if (start === end) {
            const caret = Math.max(first, start + next.length - block.length);
            area.setSelectionRange(caret, caret);
        } else {
            area.setSelectionRange(first, first + next.length);
        }
    }

    area.addEventListener("keydown", event => {
        if (event.key === "Escape") {
            leave = true;
        } else if (event.key === "Tab" && !event.ctrlKey && !event.metaKey && !event.altKey) {
            if (!leave) {
                event.preventDefault();
                indent(event.shiftKey);
            }
        } else if (event.key !== "Shift") {
            leave = false;
        }
    });
    area.addEventListener("blur", () => { leave = false; });
    area.addEventListener("input", changed);
    area.addEventListener("scroll", follow);

    document.addEventListener("keydown", event => {
        if (!(event.ctrlKey || event.metaKey) || event.altKey) return;
        const key = event.key.toLowerCase();
        if (key !== "enter" && key !== "s") return;
        event.preventDefault();
        const button = key === "s" ? saveButton : runButton;
        if (!event.repeat) button.click();
    });
    runButton.addEventListener("click", () => send("run"));
    saveButton.addEventListener("click", () => send("save"));
    resetButton.addEventListener("click", () => {
        if (confirm("Remove your edit and show the generated script?")) send("reset");
    });
    discardButton.addEventListener("click", () => {
        area.focus();
        replace(0, area.value.length, saved);
        element("message").textContent = "";
    });
    // The server holds the file, so unsaved text is saved before the download.
    download.addEventListener("click", async event => {
        if (area.value === saved) return;
        event.preventDefault();
        if (await send("save")) download.click();
    });
    addEventListener("beforeunload", event => {
        if (!keepDraft() || busy) event.preventDefault();
    });
    // The operator can start the sandbox on another page while the editor is open.
    addEventListener("focus", async () => {
        if (box.dataset.open === "true") return;
        try {
            const response = await fetch(location.href);
            const page = new DOMParser().parseFromString(await response.text(), "text/html");
            if (page.querySelector("#poc-editor")?.dataset.open !== "true") return;
            box.dataset.open = document.querySelector("#request-list").dataset.open = "true";
            element("sandbox").textContent = page.querySelector("#poc-sandbox").textContent;
            state();
        } catch { /* Studio did not answer. The next focus asks again. */ }
    });

    restoreDraft();
    highlight();
    state();
})();
