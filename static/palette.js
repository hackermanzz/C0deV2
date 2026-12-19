"use strict";
(() => {
    const key = "codevisor-theme";
    const root = document.documentElement;
    try { root.dataset.theme = localStorage.getItem(key) === "slate" ? "slate" : "sage"; }
    catch { root.dataset.theme = "sage"; }
    function bindPalette() {
        const select = document.querySelector("#palette");
        if (!select) return;
        select.value = root.dataset.theme;
        select.addEventListener("change", () => {
            root.dataset.theme = select.value;
            try { localStorage.setItem(key, select.value); } catch { /* Session-only palette. */ }
        });
    }
    document.addEventListener("DOMContentLoaded", bindPalette);
    document.addEventListener("studio:panels", bindPalette);
})();
