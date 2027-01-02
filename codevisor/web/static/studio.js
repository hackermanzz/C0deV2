"use strict";

function initUpload(uploadForm) {
    const file = document.querySelector("#project-file");
    const sample = document.querySelector("#open-sample");
    const progress = document.querySelector("#progress");
    const submit = uploadForm.querySelector("button");
    const drop = document.querySelector(".drop");

    function indicate(message, busy) {
        sample.disabled = submit.disabled = busy;
        progress.hidden = false;
        progress.textContent = message;
        progress.classList.toggle("busy", busy);
        progress.scrollIntoView({block: "nearest"});
    }

    async function poll(id) {
        try {
            const response = await fetch("/status/" + encodeURIComponent(id));
            if (response.status === 202) {
                indicate("Analyzing your revision…", true);
                setTimeout(() => poll(id), document.hidden ? 5000 : 1000);
                return;
            }
            const result = response.headers.get("content-type")?.includes("application/json")
                ? await response.json() : {};
            if (response.status === 201 && result.new) {
                location.replace("/studio/" + encodeURIComponent(result.new) + "?view=findings");
                return;
            }
            if (response.status >= 500) throw new Error();
            history.replaceState(null, "", "/studio");
            indicate(result.message || "This job is unavailable. Check your saved revisions.", false);
        } catch {
            indicate("Status unavailable. Reload to check this job again.", false);
        }
    }

    async function start(data, endpoint = uploadForm.action) {
        indicate("Sending file…", true);
        try {
            const response = await fetch(endpoint, {
                method: "POST", body: data,
                headers: {"X-Codevisor-Request-Token": document.querySelector('meta[name="codevisor-request-token"]').content}
            });
            if (response.status !== 202) {
                const result = response.headers.get("content-type")?.includes("application/json")
                    ? await response.json() : {};
                indicate(result.message || "Upload failed. Check your PHP or ZIP file and reload the page.", false);
                return;
            }
            const job = await response.text();
            const jobQuery = "?job=" + encodeURIComponent(job);
            if (!document.querySelector(".home")) {
                location.assign(document.querySelector(".studio-bar").dataset.home + jobQuery);
                return;
            }
            history.replaceState(null, "", jobQuery);
            poll(job);
        } catch {
            indicate("Could not confirm the upload. Check saved revisions before trying again.", false);
        }
    }

    file.addEventListener("change", () => {
        document.querySelector("#chosen-name").textContent = file.files[0]?.name || "Choose a file or drop it here";
    });
    for (const event of ["dragenter", "dragleave", "drop"]) {
        drop.addEventListener(event, () => drop.classList.toggle("drag", event === "dragenter"));
    }
    uploadForm.addEventListener("submit", event => {
        event.preventDefault();
        const data = new FormData(uploadForm);
        if (!data.has("render_mode")) data.set("render_mode", "studio");
        start(data);
    });
    sample.addEventListener("click", () => {
        const data = new FormData();
        data.set("file", new Blob([document.querySelector("#sample-code").textContent]), "Greeting.php");
        data.set("review_provider", "off");
        data.set("render_mode", "studio");
        start(data, sample.dataset.upload);
    });
    const job = new URLSearchParams(location.search).get("job");
    if (job && /^[a-z0-9_-]{1,180}$/i.test(job)) {
        indicate("Checking analysis…", true);
        poll(job);
    }
}

const uploadForm = document.querySelector("#submit-project");
if (uploadForm) initUpload(uploadForm);

for (const form of document.querySelectorAll("form.remove")) {
    form.addEventListener("submit", event => {
        const data = form.querySelector("button").dataset;
        const question = data.confirm || "Delete " + data.name + " and its saved notes? This cannot be undone.";
        if (!confirm(question)) event.preventDefault();
    });
}

// Shared by the findings view and the validators page. `done` shows the finished state.
let validatorTimer;
function watchValidators(done) {
    clearTimeout(validatorTimer);
    const panel = document.querySelector("[data-validator-status]");
    if (!panel) return;
    async function check() {
        try {
            const response = await fetch(panel.dataset.validatorStatus);
            if (!response.ok) throw new Error();
            const status = await response.json();
            if (!panel.isConnected) return;
            if (status.state === "queued" || status.state === "running") {
                panel.textContent = status.state === "queued" ? "Validator review queued"
                    : !status.requested ? "Scanning again with the reviews"
                    : "Reviewing validators " + Math.min(status.done + status.failed + 1, status.requested) +
                        " of " + status.requested;
                validatorTimer = setTimeout(check, document.hidden ? 8000 : 2500);
                return;
            }
            await done(panel);
        } catch {
            panel.textContent = "Could not refresh the validator review. Reload to see its results.";
        }
    }
    validatorTimer = setTimeout(check, 1500);
}

if (!document.querySelector(".work")) watchValidators(() => location.reload());

// The files that are open in Source: {path, url, state}. They stay in this browser tab, for this revision.
const revisionPath = location.pathname.split("/").slice(0, 3).join("/");
const sourceTabsKey = "source-tabs:" + revisionPath;
let sourceTabs = {open: [], current: null};
try {
    const saved = JSON.parse(sessionStorage.getItem(sourceTabsKey));
    if (Array.isArray(saved?.open)) sourceTabs = saved;
} catch { /* Storage disabled. */ }

function storeSourceTabs() {
    try { sessionStorage.setItem(sourceTabsKey, JSON.stringify(sourceTabs)); } catch { /* Tabs stay on this page only. */ }
}

function sourceTab(path) {
    return sourceTabs.open.find(tab => tab.path === path);
}

// "Source" goes back to the last open file, unless its link already has a selection.
function linkSource() {
    const link = document.querySelector('.studio-bar .tabs > a[href*="view=source"]');
    const tab = sourceTab(sourceTabs.current);
    if (!link || !tab) return null;
    const query = new URL(link.href).searchParams;
    if (["scope", "input", "variable", "control"].some(key => query.has(key))) return null;
    link.href = tab.url;
    link.dataset.tab = tab.path;
    return link;
}

// Notes and the script editor load Source as a new page, which restores the state that is saved here.
if (!document.querySelector(".work")) {
    linkSource()?.addEventListener("click", () => {
        const {url, state} = sourceTab(sourceTabs.current);
        try { sessionStorage.setItem("studio:" + revisionPath, JSON.stringify({...state, url})); } catch { /* Storage disabled. */ }
    });
}

if (document.querySelector(".work")) {
    const storageKey = "studio:" + location.pathname;
    const drafts = new Map();
    const evidenceDrafts = new Map();
    let request;
    let timer;
    let wrap = matchMedia("(max-width: 760px)").matches;
    let hiddenPanels;

    // Groups and closed sections of the findings list. A new copy of the list keeps the ones that were open.
    function openGroups() {
        return Array.from(document.querySelectorAll(".findings details[data-keep][open]"), item => item.dataset.keep);
    }

    function panelState() {
        return {
            groups: openGroups(),
            tree: hiddenPanels?.tree ?? document.querySelector(".tree").scrollTop,
            inspector: hiddenPanels?.inspector ?? document.querySelector(".inspector").scrollTop,
            inputs: document.querySelector(".locations").open,
            scopes: document.querySelector(".scopes").open,
            wrap
        };
    }

    function viewState() {
        return {...panelState(), code: document.querySelector(".code")?.scrollTop,
            selection: document.querySelector("#trace-variable")?.dataset.selection,
            main: document.querySelector(".main-view").scrollTop, wide: !!hiddenPanels};
    }

    // After Back or Forward, location is already the next page. Thus the path comes from the page that is shown.
    function saveSourceTab() {
        const tab = sourceTab(document.querySelector(".source-tabs")?.dataset.path);
        if (!tab) return;
        tab.state = viewState();
        storeSourceTabs();
    }

    function showSourceTabs() {
        const strip = document.querySelector(".source-tabs");
        const path = strip?.dataset.path;
        if (path) {
            let tab = sourceTab(path);
            if (!tab) {
                tab = {path};
                const current = sourceTabs.open.findIndex(item => item.path === sourceTabs.current);
                sourceTabs.open.splice(current < 0 ? sourceTabs.open.length : current + 1, 0, tab);
            }
            tab.url = location.href;
            sourceTabs.current = path;
            storeSourceTabs();
        }
        linkSource();
        if (!strip) return;
        const names = sourceTabs.open.map(tab => tab.path.split("/").pop());
        strip.replaceChildren(...sourceTabs.open.map((tab, i) => {
            const item = document.createElement("div");
            item.className = "source-tab";
            const link = document.createElement("a");
            link.href = tab.url;
            link.title = link.dataset.tab = tab.path;
            link.textContent = names[i];
            if (names.indexOf(names[i]) !== names.lastIndexOf(names[i])) {
                const folder = document.createElement("small");
                folder.textContent = tab.path.split("/").slice(0, -1).join("/") || "/";
                link.append(folder);
            }
            if (tab.path === path) link.setAttribute("aria-current", "page");
            item.append(link);
            if (names.length > 1) {
                const close = document.createElement("button");
                close.type = "button";
                close.dataset.closeTab = tab.path;
                close.setAttribute("aria-label", "Close " + tab.path);
                close.textContent = "×";
                item.append(close);
            }
            return item;
        }));
        const shown = strip.querySelector("[aria-current]")?.parentElement;
        if (shown) strip.scrollLeft = shown.offsetLeft - (strip.clientWidth - shown.offsetWidth) / 2;
    }

    function removeSourceTab(path) {
        const index = sourceTabs.open.findIndex(tab => tab.path === path);
        if (index < 0) return;
        sourceTabs.open.splice(index, 1);
        if (sourceTabs.current === path) {
            sourceTabs.current = (sourceTabs.open[index] || sourceTabs.open[index - 1])?.path ?? null;
        }
        storeSourceTabs();
    }

    function openSourceTab(path) {
        const tab = sourceTab(path);
        if (tab) navigate(tab.url, null, null, {tab});
    }

    function closeSourceTab(path) {
        const shown = document.querySelector(".source-tabs").dataset.path === path;
        removeSourceTab(path);
        if (shown) openSourceTab(sourceTabs.current);
        else showSourceTabs();
    }

    function remember() {
        const state = panelState();
        history.replaceState(viewState(), "");
        try { sessionStorage.setItem(storageKey, JSON.stringify({...history.state, url: location.href})); } catch { /* Storage disabled. */ }
        return state;
    }

    // Inputs and scopes matter little while reading findings, so that view starts with them folded away.
    function treeKey() {
        return "studio-tree:" + (document.querySelector(".work")?.dataset.mode === "findings" ? "findings" : "other");
    }

    function treeOpen() {
        let saved = null;
        try { saved = localStorage.getItem(treeKey()); } catch { /* Storage disabled. */ }
        return saved ? saved === "open" : document.querySelector(".work")?.dataset.mode !== "findings";
    }

    function setTree(open, save) {
        const work = document.querySelector(".work");
        const button = document.querySelector("#tree-toggle");
        if (!work || !button) return;
        work.classList.toggle("tree-collapsed", !open);
        button.setAttribute("aria-expanded", String(open));
        button.title = open ? "Hide inputs and scopes" : "Show inputs and scopes";
        if (save) {
            try { localStorage.setItem(treeKey(), open ? "open" : "closed"); } catch { /* Storage disabled. */ }
        }
    }

    function setWrap(enabled) {
        wrap = enabled;
        document.querySelector(".code")?.classList.toggle("wrap", enabled);
        document.querySelector("#wrap")?.setAttribute("aria-pressed", String(enabled));
    }

    function setWide(enabled) {
        const button = document.querySelector("#wide");
        if (!button) return;
        const positions = panelState();
        hiddenPanels = enabled ? positions : null;
        document.querySelector(".work").classList.toggle("wide", enabled);
        button.setAttribute("aria-pressed", String(enabled));
        button.textContent = enabled ? "Show panels" : "Full width";
        if (!enabled) {
            document.querySelector(".tree").scrollTop = positions.tree;
            document.querySelector(".inspector").scrollTop = positions.inspector;
        }
    }

    function draftKey(form) {
        return form.elements.scope_id.value + "/" + form.elements.anchor.value;
    }

    function saveDraft() {
        const evidence = document.querySelector(".add-evidence form");
        if (evidence?.dataset.edited) {
            evidenceDrafts.set(evidence.elements.key.value, evidence);
        }
        const form = document.querySelector(".write-note form");
        if (!form) return;
        const fields = Array.from(form.querySelectorAll("textarea"), field => field.value);
        if (fields.some(Boolean)) drafts.set(draftKey(form), fields);
        else drafts.delete(draftKey(form));
    }

    // A modal finding panel blocks the floating script window, so it is not modal while that window is open.
    function openFinding(sheet) {
        sheet.close();
        if (document.querySelector(".script-window")) sheet.show();
        else sheet.showModal();
    }
    document.addEventListener("script-window", () => {
        const sheet = document.querySelector(".detail-sheet[open]");
        if (sheet) openFinding(sheet);
    });

    function restore(state, target) {
        for (const item of document.querySelectorAll(".findings details[data-keep]")) {
            if (state.groups?.includes(item.dataset.keep)) item.open = true;
        }
        hiddenPanels = null;
        setTree(treeOpen(), false);
        showSourceTabs();  // before the scroll positions, because the tabs change the height of the code
        const tree = document.querySelector(".tree");
        for (const [group, open] of [[".locations", state.inputs], [".scopes", state.scopes]]) {
            if (open !== undefined) tree.querySelector(group).open = open;
        }
        tree.scrollTop = state.tree || 0;
        const inspector = document.querySelector(".inspector");
        const sheet = inspector.closest(".detail-sheet");
        if (sheet) {
            openFinding(sheet);
            const close = () => sheet.querySelector(".finding-x").click();
            sheet.addEventListener("cancel", event => { event.preventDefault(); close(); });
            sheet.addEventListener("click", event => {
                if (event.target === sheet && event.clientX < sheet.getBoundingClientRect().left) close();
            });
        }
        const evidence = inspector.querySelector(".add-evidence form");
        if (evidence) {
            const draft = evidenceDrafts.get(evidence.elements.key.value);
            if (draft) {
                draft.action = evidence.action;
                evidence.closest("details").open = true;
                evidence.replaceWith(draft);
            }
        }
        const form = inspector.querySelector(".write-note form");
        const fields = form && drafts.get(draftKey(form));
        if (fields) {
            form.closest("details").open = true;
            form.querySelector("details").open = !!(fields[1] || fields[2]);
            form.querySelectorAll("textarea").forEach((field, i) => field.value = fields[i]);
        }
        inspector.scrollTop = state.inspector || 0;
        setWrap(state.wrap ?? wrap);
        if (state.wide) setWide(true);
        document.querySelector(".main-view").scrollTop = state.main || 0;
        revealFinding(state);
        const code = document.querySelector('[data-mode="source"] .code');
        if (code) {
            const row = code.querySelector(".active");
            if (state.code !== undefined) code.scrollTop = state.code;
            else if (row) code.scrollTop = row.offsetTop - (code.clientHeight - row.clientHeight) / 2;
        }
        if (target) {
            const match = Array.from(tree.querySelectorAll("a")).find(a => a.href === target);
            match?.focus({preventScroll: true});
        }
        if (location.hash === "#sites") document.querySelector("#sites")?.scrollIntoView({block:"nearest"});
        if (location.hash === "#finding-evidence") document.querySelector("#finding-evidence")?.scrollIntoView({block:"start"});
        if (/^#ref-\d+$/.test(location.hash)) document.querySelector(location.hash)?.scrollIntoView({block:"nearest"});
        const selected = state.selection ?? document.querySelector("#trace-variable")?.dataset.selection;
        if (selected && /^\d+$/.test(selected)) {
            selectVariable(code?.querySelector('[data-variable="' + selected + '"]'));
        } else if (state.selection === "") {
            selectVariable(null);
        }
        rememberStudioView();
        watchReview();
        watchTriage();
        watchSummary();
        watchConfirm();
        watchReviews();
    }

    function watchReviews() {
        watchValidators(async panel => {
            const updated = await fetch(panel.dataset.refresh);
            if (!updated.ok) throw new Error();
            const fresh = new DOMParser().parseFromString(await updated.text(), "text/html");
            if (panel.isConnected) refreshFindings(fresh);
        });
    }

    function selectVariable(token) {
        const button = document.querySelector("#trace-variable");
        if (!button) return;
        document.querySelector('.selectable[aria-pressed="true"]')?.setAttribute("aria-pressed", "false");
        token?.setAttribute("aria-pressed", "true");
        button.disabled = !token;
        button.dataset.selection = token?.dataset.variable || "";
        const hint = document.querySelector(".trace-hint");
        hint.textContent = token ? "Selected " + token.textContent + " · L" +
            token.closest(".line").querySelector(".number").textContent :
            "Choose one complete PHP variable in the source.";
    }

    document.addEventListener("selectionchange", () => {
        const selection = getSelection();
        if (!selection?.rangeCount || selection.isCollapsed) return;
        const range = selection.getRangeAt(0);
        const code = document.querySelector(".code");
        if (!code || !range.intersectsNode(code)) return;
        const tokens = Array.from(code.querySelectorAll("[data-variable]")).filter(el => range.intersectsNode(el));
        const token = tokens[0];
        selectVariable(tokens.length === 1 && [token.textContent, token.textContent.slice(1)].includes(
            selection.toString().trim()) ? token : null);
    });

    document.addEventListener("keydown", event => {
        if (event.target.matches("[data-variable]") && ["Enter", " "].includes(event.key)) {
            event.preventDefault();
            selectVariable(event.target);
            document.querySelector("#trace-variable").focus();
        }
    });

    const KEEP_PLACE = new Set(["findings", "security"]);
    const desktop = matchMedia("(min-width: 961px) and (min-height: 540px)");
    const viewedKey = "studio-viewed:" + location.pathname;

    function viewOf(url) {
        return new URL(url, location.href).searchParams.get("view") || "source";
    }

    // Opened findings are remembered in this browser only, so a long list shows what is left to read.
    function markViewed() {
        let seen;
        try { seen = new Set(JSON.parse(localStorage.getItem(viewedKey)) || []); } catch { seen = new Set(); }
        const id = document.querySelector("#finding-detail")?.dataset.finding;
        if (id && !seen.has(id)) {
            seen.add(id);
            try { localStorage.setItem(viewedKey, JSON.stringify(Array.from(seen).slice(-3000))); } catch { /* Storage disabled. */ }
        }
        for (const row of document.querySelectorAll(".finding-row[data-finding]")) {
            row.classList.toggle("viewed", seen.has(row.dataset.finding) && !row.hasAttribute("aria-current"));
        }
    }

    function revealFinding(state) {
        if (document.querySelector(".work")?.dataset.mode !== "findings") return;
        markViewed();
        const detail = document.querySelector("#finding-detail");
        const current = document.querySelector('#finding-list .finding-row[aria-current]') ||
            document.querySelector('.finding-row[aria-current]');
        // A click on a file row replaces the page, so give the keyboard focus back to that row.
        const file = document.getElementById(location.hash.slice(1));
        if (!detail && file?.matches(".file-link")) file.focus({preventScroll: true});
        if (!detail && state.lastFinding) {
            const prior = Array.from(document.querySelectorAll("#finding-list .finding-row"))
                .find(row => row.dataset.finding === state.lastFinding);
            prior?.querySelector(".finding-title")?.focus({preventScroll: true});
        }
        if (state.toList) {
            document.querySelector("#finding-list")?.scrollIntoView({block: "start"});
        } else if (!desktop.matches) {
            if (!detail && state.lastFinding) {
                document.querySelector('#finding-list .finding-row[data-finding="' + state.lastFinding + '"]')?.scrollIntoView({block: "center"});
            }
        } else if (current && state.main === undefined) {
            current.scrollIntoView({block: "center"});
        } else if (current && state.follow) {
            current.scrollIntoView({block: "nearest"});
        }
    }

    function refreshFindings(fresh) {
        const main = document.querySelector(".main-view");
        const offset = main.scrollTop;
        const groups = openGroups();
        // Background jobs must not replace the owner's forms while they type, and #site-settings is such a form.
        // For #site-issues, replace only the content, so that an open sidebar stays open.
        for (const selector of ["#site-issues .site-fields", "section.findings", "#finding-detail .finding-meta", "#finding-detail .finding-toolbar",
                                "#finding-detail .ai-verdict", "#finding-detail .confirm-section",
                                "#finding-detail .suppression", "#finding-detail .validators-section"]) {
            const next = fresh.querySelector(selector);
            const current = document.querySelector(selector);
            if (next && current) current.replaceWith(next);
        }
        for (const item of document.querySelectorAll(".findings details[data-keep]")) {
            item.open = groups.includes(item.dataset.keep);
        }
        main.scrollTop = offset;
        markViewed();
        watchTriage();
        watchSummary();
        watchConfirm();
        watchReviews();
    }

    // Only reuse the reader for URLs in this revision. Every response still passes Flask's checks.
    async function navigate(url, backState, target, options = {}) {
        request?.abort();
        const controller = request = new AbortController();
        const work = document.querySelector(".work");
        work.setAttribute("aria-busy", "true");
        try {
            const response = await fetch(url, {signal: controller.signal});
            if (!response.ok || response.redirected) throw new Error();
            const doc = new DOMParser().parseFromString(await response.text(), "text/html");
            const next = doc.querySelector(".work");
            if (!next) throw new Error();
            if (controller.signal.aborted) return;
            saveSourceTab();
            const left = backState ?? remember();
            const state = options.tab ? {...options.tab.state} : left;
            if (!backState && next.querySelector("#wide")) state.wide = !!hiddenPanels;
            if (!backState && !options.tab) {
                // Same-view list moves keep their place; a new view starts at the top or at its selection.
                state.main = options.keep && !options.toList ? document.querySelector(".main-view").scrollTop : undefined;
                state.toList = !!options.toList;
                state.follow = !!options.keep;
                state.lastFinding = document.querySelector("#finding-detail")?.dataset.finding;
                if (options.keep && viewOf(url) === "findings") state.inspector = 0;
                // A search or another page of the lists must not move the file that the reader has open.
                const path = work.querySelector(".source-tabs")?.dataset.path;
                if (options.lists && path && next.querySelector(".source-tabs")?.dataset.path === path) {
                    ({code: state.code, selection: state.selection} = viewState());
                }
            }
            if (!backState) history.pushState(state, "", url);
            saveDraft();
            work.replaceWith(next);
            restore(state, target);
            if (options.tab) document.querySelector(".source-tab [aria-current]")?.focus({preventScroll: true});
        } catch {
            if (controller.signal.aborted) return;
            if (options.tab) removeSourceTab(options.tab.path);  // a new scan can remove the finding of a saved link
            location.assign(url);
        }
    }

    document.addEventListener("click", event => {
        const token = event.target.closest("[data-variable]");
        if (token && getSelection().isCollapsed) {
            selectVariable(token);
            return;
        }
        const trace = event.target.closest("#trace-variable");
        if (trace && trace.dataset.selection) {
            const url = new URL(trace.dataset.url, location.href);
            url.searchParams.set("variable", trace.dataset.selection);
            navigate(url);
            return;
        }
        if (event.target.closest("#wide")) {
            setWide(!hiddenPanels);
            return;
        }
        if (event.target.closest("#tree-toggle")) {
            setTree(document.querySelector(".work").classList.contains("tree-collapsed"), true);
            return;
        }
        if (event.target.closest("#wrap")) {
            setWrap(!wrap);
            return;
        }
        const closer = event.target.closest("[data-close-tab]");
        if (closer) {
            closeSourceTab(closer.dataset.closeTab);
            return;
        }
        const row = event.target.closest(".finding-row[data-finding]");
        if (row && !event.target.closest("a, button, input, select, summary") && getSelection().isCollapsed &&
            !event.button && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
            row.querySelector(".finding-title")?.click();
            return;
        }
        const opener = event.target.closest("[data-sheet]");
        if (opener) {
            event.preventDefault();
            const sheet = document.getElementById(opener.dataset.sheet);
            sheet.showModal();
            if (opener.hash) sheet.querySelector(opener.hash)?.scrollIntoView();
            return;
        }
        if (event.target.matches(".site-sheet") && event.clientX < event.target.getBoundingClientRect().left) {
            event.target.close();
            return;
        }
        const link = event.target.closest(".work a[href]");
        if (!link || link.getAttribute("href").startsWith("#") || event.defaultPrevented || event.button || event.metaKey || event.ctrlKey ||
            event.altKey || event.shiftKey || link.target || link.origin !== location.origin ||
            link.pathname !== location.pathname) return;
        event.preventDefault();
        if (link.dataset.tab) {
            if (!link.closest(".source-tab") || !link.hasAttribute("aria-current")) openSourceTab(link.dataset.tab);
            return;
        }
        const view = viewOf(link.href);
        navigate(link.href, null, link.closest(".tree") && link.href, {
            keep: KEEP_PLACE.has(view) && view === document.querySelector(".work").dataset.mode,
            toList: !!link.closest(".pager, .group-all"),
            lists: !!link.closest(".tree") && !link.matches(".tree-row")
        });
    });

    document.addEventListener("keydown", event => {
        if (document.querySelector(".work")?.dataset.mode !== "findings") return;
        if (document.querySelector(".studio-dialog[open], .site-sheet[open]")) return;
        if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || event.repeat) return;
        if (event.target.closest?.("input, textarea, select, button, [contenteditable]")) return;
        const detail = document.querySelector("#finding-detail");
        let link = null;
        if (detail && ["j", "k", "s", "o", "Escape"].includes(event.key)) {
            link = detail.querySelector('[data-key="' + event.key + '"]');
        } else if (!detail && event.key === "j") {
            link = document.querySelector('#finding-list [data-list-key="j"]');
        } else if (!detail && event.key === "k") {
            link = document.querySelector('#finding-list [data-list-key="k"]');
        }
        if (!link) return;
        event.preventDefault();
        link.click();
    });
    document.addEventListener("input", event => {
        const form = event.target.closest(".add-evidence form");
        if (!form) return;
        form.dataset.edited = "true";
        form.elements.reference.required = form.elements.result.value !== "none";
        if (form.elements.revision && event.target.name === "decision" && event.target.value !== "fixed") {
            form.elements.revision.value = "";
        }
    });
    document.addEventListener("submit", event => {
        if (!event.target.matches(".search, .lead-picker")) return;
        event.preventDefault();
        const url = new URL(event.target.action);
        url.search = new URLSearchParams(new FormData(event.target));
        url.hash = "";
        navigate(url, null, null, {lists: event.target.matches(".search")});
    });
    window.addEventListener("popstate", event => navigate(location.href, event.state || {}));
    window.addEventListener("pagehide", () => { saveSourceTab(); remember(); });

    let triageTimer;
    function watchTriage() {
        clearTimeout(triageTimer);
        const panel = document.querySelector("[data-triage-status]");
        if (!panel) return;
        async function check() {
            try {
                const response = await fetch(panel.dataset.triageStatus);
                if (!response.ok) throw new Error();
                const status = await response.json();
                if (!panel.isConnected) return;
                if (status.state === "queued" || status.state === "running") {
                    panel.textContent = status.state === "queued" ? "Claude check queued"
                        : "Claude is checking " + Math.min(status.done + status.failed + 1, status.requested) + " of " + status.requested;
                    triageTimer = setTimeout(check, document.hidden ? 8000 : 2500);
                    return;
                }
                const updated = await fetch(panel.dataset.refresh);
                if (!updated.ok) throw new Error();
                const fresh = new DOMParser().parseFromString(await updated.text(), "text/html");
                if (panel.isConnected) refreshFindings(fresh);
            } catch {
                panel.textContent = "Could not refresh the Claude check. Reload to see its results.";
            }
        }
        triageTimer = setTimeout(check, 1500);
    }

    let confirmTimers = [];
    // Dynamic confirmation and the start of a standalone sandbox use the same status polling.
    function watchConfirm() {
        confirmTimers.forEach(clearTimeout);
        confirmTimers = [];
        document.querySelectorAll("[data-confirm-status]").forEach(watchStatus);
    }

    function watchStatus(panel, index) {
        async function check() {
            try {
                const response = await fetch(panel.dataset.confirmStatus);
                if (!response.ok) throw new Error();
                const status = await response.json();
                if (!panel.isConnected) return;
                const active = status.state === "queued" || status.state === "running";
                if (status.signature === panel.dataset.signature && active) {
                    confirmTimers[index] = setTimeout(check, document.hidden ? 8000 : 3000);
                    return;
                }
                const updated = await fetch(panel.dataset.refresh);
                if (!updated.ok) throw new Error();
                const fresh = new DOMParser().parseFromString(await updated.text(), "text/html");
                if (panel.isConnected) refreshFindings(fresh);
            } catch {
                panel.textContent = panel.dataset.error || "Could not refresh dynamic confirmation. Reload to see its results.";
            }
        }
        confirmTimers[index] = setTimeout(check, 1500);
    }

    document.addEventListener("click", event => {
        const button = event.target.closest?.("[data-copy]");
        if (!button) return;
        const done = () => { button.textContent = "Copied"; setTimeout(() => { button.textContent = "Copy path"; }, 1500); };
        navigator.clipboard?.writeText(button.dataset.copy).then(done, () => {
            const range = document.createRange();
            range.selectNodeContents(document.getElementById("confirm-path") || button);
            getSelection().removeAllRanges(); getSelection().addRange(range);
        });
    });

    let summaryTimer;
    function watchSummary() {
        clearTimeout(summaryTimer);
        const panel = document.querySelector("[data-summary-status]");
        if (!panel) return;
        async function check() {
            try {
                const response = await fetch(panel.dataset.summaryStatus);
                if (!response.ok) throw new Error();
                const status = await response.json();
                if (!panel.isConnected) return;
                if (status.state === "queued" || status.state === "running") {
                    summaryTimer = setTimeout(check, document.hidden ? 8000 : 2500);
                    return;
                }
                const updated = await fetch(panel.dataset.refresh);
                if (!updated.ok) throw new Error();
                const fresh = new DOMParser().parseFromString(await updated.text(), "text/html");
                if (panel.isConnected) refreshFindings(fresh);
            } catch {
                panel.textContent = "Could not refresh the summary. Reload to see it.";
            }
        }
        summaryTimer = setTimeout(check, 1500);
    }

    function watchReview() {
        clearTimeout(timer);
        const pending = document.querySelector("[data-model-status]");
        if (!pending) return;
        async function check() {
            try {
                const response = await fetch(pending.dataset.modelStatus);
                if (!response.ok) throw new Error();
                const {state} = await response.json();
                if (!pending.isConnected) return;
                if (state === "pending") {
                    timer = setTimeout(check, document.hidden ? 5000 : 1500);
                    return;
                }
                const updated = await fetch(pending.dataset.refresh);
                if (!updated.ok) throw new Error();
                const fresh = new DOMParser().parseFromString(await updated.text(), "text/html");
                if (!pending.isConnected) return;
                const tree = document.querySelector(".tree");
                const offset = tree.scrollTop;
                // A call may appear in more than one branch. Keep the active graph and drafts in place.
                const reviews = new Map(Array.from(fresh.querySelectorAll("[data-control-review]"),
                    el => [el.dataset.controlReview, el]));
                for (const label of document.querySelectorAll("[data-control-review]")) {
                    if (label.closest("#control-list")) continue;
                    const next = reviews.get(label.dataset.controlReview);
                    if (next) label.replaceWith(next.cloneNode(true));
                    else label.remove();
                }
                for (const selector of ["#model-panel", ".locations", "#control-summary", "#control-list"]) {
                    const current = document.querySelector(selector);
                    const next = fresh.querySelector(selector);
                    if (!current || !next) continue;
                    if (next.tagName === "DETAILS") next.open = current.open;
                    current.replaceWith(next);
                }
                tree.scrollTop = offset;
            } catch {
                pending.textContent = "Could not refresh model status. Reload to check again.";
            }
        }
        timer = setTimeout(check, 1200);
    }

    let initial = history.state;
    if (!initial) {
        try { initial = JSON.parse(sessionStorage.getItem(storageKey)); } catch { /* Storage disabled. */ }
    }
    if (initial?.url && initial.url !== location.href) {
        // A new source anchor needs its own line position but keeps the reader preferences.
        const {tree, inputs, scopes, wrap} = initial;
        initial = {tree, inputs, scopes, wrap};
    }
    restore(initial || {});
    remember();
}
