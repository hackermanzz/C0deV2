"use strict";

// Only the current owner's server-rendered links are eligible for resume.
function rememberStudioView() {
    const revision = document.querySelector("[data-revision-root]")?.dataset.revisionRoot || location.pathname;
    const current = new URL(location.href);
    current.searchParams.delete("saved");
    try {
        sessionStorage.setItem("studio:view:" + revision, current.pathname + current.search + current.hash);
        // Keep free-text searches and URL fragments in this tab only.
        const params = new URLSearchParams();
        const view = document.querySelector(".work")?.dataset.mode;
        if (view) params.set("view", view);
        for (const key of ["scope", "page", "input", "call", "instruction", "block", "variable", "markers", "step", "lead", "control"]) {
            const value = current.searchParams.get(key);
            if (/^\d+$/.test(value)) params.set(key, value);
        }
        localStorage.setItem("studio:last", JSON.stringify({
            revision, path: current.pathname + (params.size ? "?" + params : "")
        }));
    } catch { /* Project links still work with storage disabled. */ }
}

(() => {
    const home = document.querySelector(".home");
    const base = document.querySelector(".studio-bar").dataset.home;
    let loading;

    function projectLinks(resume) {
        try {
            const last = JSON.parse(localStorage.getItem("studio:last") || "null");
            for (const link of document.querySelectorAll("a[data-project]")) {
                const path = link.pathname;
                const saved = sessionStorage.getItem("studio:view:" + path) ||
                    (last?.revision === path && last.path);
                if (!saved) continue;
                const url = new URL(saved, location.origin);
                if (url.origin !== location.origin || ![path, path + "/notes"].includes(url.pathname)) continue;
                link.href = url.href;
                if (resume && last?.revision === path) {
                    location.replace(link.href);
                    return;
                }
            }
        } catch { /* Ignore stale or unavailable storage. */ }
    }

    // Load account state only when opening a dialog, never on each source navigation.
    async function loadPanels() {
        const response = await fetch(base);
        if (!response.ok) throw new Error("Studio unavailable");
        const page = new DOMParser().parseFromString(await response.text(), "text/html");
        const panels = page.getElementById("studio-panels");
        const modules = Array.from(panels.querySelectorAll("script[type=module]"), script => {
            const url = new URL(script.getAttribute("src"), location.href);
            script.remove();
            return url.href;
        });
        document.body.append(panels);
        document.dispatchEvent(new Event("studio:panels"));
        initUpload(panels.querySelector("#submit-project"));
        await Promise.all(modules.map(url => import(url)));
    }

    async function openPanel(id) {
        if (!document.getElementById("studio-panels")) {
            try {
                loading ??= loadPanels();
                await loading;
            } catch {
                location.assign(base + (id === "settings" ? "#connect-accounts" : id === "project-picker" ? "#projects" : "#new-review"));
                return;
            }
        }
        if (id === "project-picker") projectLinks(false);
        const panel = document.getElementById(id);
        if (!panel.open) panel.showModal();
    }

    document.addEventListener("click", event => {
        const menu = document.querySelector(".more[open]");
        if (menu && !event.target.closest(".more summary")) menu.open = false;
        const close = event.target.closest("[data-close]");
        if (close) close.closest("dialog").close();
        const trigger = event.target.closest("[data-panel]");
        if (trigger) openPanel(trigger.dataset.panel);
        if (event.target.closest('#new-review a[href$="#connect-accounts"]')) {
            event.preventDefault();
            openPanel("settings");
        }
    });
    document.addEventListener("keydown", event => {
        const menu = document.querySelector(".more[open]");
        if (event.key === "Escape" && menu) {
            menu.open = false;
            menu.querySelector("summary").focus();
        }
    });
    document.addEventListener("close", event => {
        if (event.target.hasAttribute("data-resubmit")) location.replace(base + "#projects");
        if (home && ["#connect-accounts", "#new-review"].includes(location.hash) &&
            !document.querySelector(".studio-dialog[open]")) history.replaceState(null, "", "#projects");
    }, true);

    if (home) {
        projectLinks(home.dataset.resume === "yes" && !location.search && !location.hash);
        if (location.hash === "#connect-accounts") openPanel("settings");
        else if (location.hash === "#new-review" || document.querySelector("[data-resubmit]") ||
                 new URLSearchParams(location.search).has("job") ||
                 (!location.hash && !document.querySelector("[data-project]"))) openPanel("new-review");
    }
    const book = document.querySelector("#notebook");
    if (book) {
        rememberStudioView();
        book.addEventListener("input", () => {
            document.querySelector(".note-save small").textContent = "Unsaved changes";
        });
        window.addEventListener("beforeunload", event => {
            if (book.value !== book.defaultValue) event.preventDefault();
        });
        book.form.addEventListener("submit", () => { book.defaultValue = book.value; });
    }
})();
