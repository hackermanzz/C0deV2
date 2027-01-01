"use strict";
/* A floating window with the script editor over the other Studio pages of a project. The window is outside of .work,
   which studio.js replaces when the operator opens another view, so the editor does not reload. After a full page load
   it opens again from sessionStorage, and poc_editor.js brings back the unsaved text. */
(() => {
    if (window !== window.parent) return;  // this page is in the window
    const key = "script-window:" + location.pathname.split("/").slice(0, 3).join("/");
    const MARGIN = 8, MIN_WIDTH = 320, MIN_HEIGHT = 240, STEP = 24;
    let state = null, box = null, frame = null, lastOnPage = null;

    try { state = JSON.parse(sessionStorage.getItem(key)); } catch { /* Storage disabled. */ }

    function store() {
        try { sessionStorage.setItem(key, JSON.stringify(state)); } catch { /* The window stays on this page only. */ }
    }

    function between(value, low, high) {
        return Math.max(low, Math.min(value, high));
    }

    // Keep the whole window on the screen. `state` keeps the operator's own size for a larger screen.
    function place() {
        const width = between(state.width, MIN_WIDTH, Math.max(MIN_WIDTH, innerWidth - 2 * MARGIN));
        const height = between(state.height, MIN_HEIGHT, Math.max(MIN_HEIGHT, innerHeight - 2 * MARGIN));
        box.classList.toggle("folded", state.folded);
        box.style.width = width + "px";
        box.style.height = state.folded ? "auto" : height + "px";
        box.style.left = between(state.left, MARGIN, Math.max(MARGIN, innerWidth - width - MARGIN)) + "px";
        box.style.top = between(state.top, MARGIN, Math.max(MARGIN, innerHeight - box.offsetHeight - MARGIN)) + "px";
        const fold = box.querySelector(".script-fold");
        fold.textContent = state.folded ? "Show" : "Hide";
        fold.setAttribute("aria-expanded", String(!state.folded));
    }

    // Move or resize with the pointer or the arrow keys.
    function grip(handle, across, down) {
        const change = (start, x, y) => {
            state[across] = start[across] + x;
            state[down] = start[down] + y;
            place();
        };
        const shown = () => {
            const {left, top, width, height} = box.getBoundingClientRect();
            return {left, top, width, height};
        };
        handle.addEventListener("pointerdown", event => {
            if (event.button || event.target.closest("a, button") !== handle.closest("button")) return;
            const start = shown(), {clientX, clientY} = event;
            const move = next => change(start, next.clientX - clientX, next.clientY - clientY);
            handle.setPointerCapture(event.pointerId);
            handle.addEventListener("pointermove", move);
            handle.addEventListener("lostpointercapture", () => {
                handle.removeEventListener("pointermove", move);
                store();
            }, {once: true});
        });
        handle.addEventListener("keydown", event => {
            const step = {ArrowLeft: [-STEP, 0], ArrowRight: [STEP, 0], ArrowUp: [0, -STEP], ArrowDown: [0, STEP]}[event.key];
            if (!step || event.target !== handle) return;
            event.preventDefault();
            change(shown(), ...step);
            store();
        });
    }

    function fold(folded) {
        state.folded = folded;
        place();
        store();
    }

    function focusEditor() {
        if (state.folded) fold(false);
        frame.contentWindow.focus();
        frame.contentDocument?.querySelector("#poc-editor textarea")?.focus({preventScroll: true});
    }

    function focusPage() {
        const target = lastOnPage?.isConnected ? lastOnPage
            : document.querySelector(".code") || document.querySelector(".main-view") || document.querySelector("main");
        if (!target) return;
        if (target.tabIndex < 0) target.tabIndex = -1;
        target.focus({preventScroll: true});
    }

    function switchFocus(event) {
        if (!box || event.key !== "F2" || event.ctrlKey || event.altKey || event.metaKey || event.shiftKey) return;
        event.preventDefault();
        if (box.contains(document.activeElement) && !state.folded) focusPage();
        else focusEditor();
    }

    function close() {
        box.remove();
        box = frame = state = null;
        try { sessionStorage.removeItem(key); } catch { /* Storage disabled. */ }
        document.dispatchEvent(new Event("script-window"));
    }

    function loaded(focus) {
        const page = frame.contentDocument;
        if (!page?.querySelector("#poc-editor")) {
            // Studio shows the project page after "Delete test". Any other page is an error, so leave it readable.
            if (!page?.querySelector(".work")) return;
            close();
            if (document.querySelector("#own-tests")) location.reload();
            return;
        }
        page.documentElement.classList.add("in-window");
        page.addEventListener("keydown", switchFocus);
        // :focus-within does not see the focus inside a frame.
        const mark = () => setTimeout(() => box?.classList.toggle("active", document.activeElement === frame));
        page.addEventListener("focusin", mark);
        frame.contentWindow.addEventListener("focus", mark);
        frame.contentWindow.addEventListener("blur", mark);
        mark();
        box.querySelector("strong").textContent = page.querySelector("#poc-title").textContent;
        if (focus) focusEditor();
    }

    function build(focus) {
        box?.remove();
        box = document.createElement("section");
        box.className = "script-window";
        box.setAttribute("aria-label", "Script window");
        box.innerHTML = '<header tabindex="0" role="group" aria-label="Title bar. Arrow keys move the window.">' +
            '<strong>Script</strong><button type="button" class="tool script-fold"></button>' +
            '<a class="tool script-full">Full page</a>' +
            '<button type="button" class="tool script-close" aria-label="Close the script window">×</button></header>' +
            '<iframe title="Script editor"></iframe>' +
            '<footer><small><kbd>F2</kbd> moves between the script and the page.</small>' +
            '<button type="button" class="script-size" aria-label="Resize with the arrow keys"></button></footer>';
        frame = box.querySelector("iframe");
        frame.src = box.querySelector(".script-full").href = state.url;
        let first = focus;
        frame.addEventListener("load", () => { loaded(first); first = false; });
        box.querySelector(".script-fold").addEventListener("click", () => fold(!state.folded));
        box.querySelector(".script-close").addEventListener("click", close);
        box.querySelector(".script-full").addEventListener("click", event => {
            if (event.ctrlKey || event.metaKey || event.shiftKey) return;
            try { sessionStorage.removeItem(key); } catch { /* Storage disabled. */ }
        });
        grip(box.querySelector("header"), "left", "top");
        grip(box.querySelector(".script-size"), "width", "height");
        document.body.append(box);
        place();
        document.dispatchEvent(new Event("script-window"));  // studio.js: a modal finding panel would block the window
    }

    function choose(url) {
        const height = Math.round(innerHeight * .7), width = Math.min(700, Math.round(innerWidth * .46));
        // The finding panel is on the right side.
        const left = document.querySelector(".detail-sheet[open]") ? 2 * MARGIN : innerWidth - width - 2 * MARGIN;
        state = {left, top: innerHeight - height - 2 * MARGIN, width, height, ...state, url, folded: false};
        store();
    }

    document.addEventListener("click", event => {
        const opener = event.target.closest("[data-script-window]");
        if (!opener || event.ctrlKey || event.metaKey || event.shiftKey) return;
        const same = box && state.url === opener.dataset.scriptWindow;
        choose(opener.dataset.scriptWindow);
        if (opener.href) return;  // the editor page: the link opens the source, and the window opens there
        if (same) focusEditor();
        else build(true);
    });
    document.addEventListener("keydown", switchFocus);
    document.addEventListener("focusin", event => {
        if (box && !box.contains(event.target)) lastOnPage = event.target;
    });
    addEventListener("resize", () => { if (box) place(); });

    if (state?.url && !document.querySelector("#poc-editor")) build(false);
})();
