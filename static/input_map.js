"use strict";

// Only restore a position when returning to the same revision, filter pair and page.
const filters = new URLSearchParams(location.search);
const positionKey = JSON.stringify([location.pathname, filters.get("category"), filters.get("focus"),
    filters.get("page") || "1"]);
try {
    const position = sessionStorage.getItem(positionKey);
    if (position !== null) {
        window.scrollTo(0, Number(position));
        sessionStorage.removeItem(positionKey);
    }
} catch { /* The links also retain filters without session storage. */ }
document.addEventListener("click", event => {
    if (!event.target.closest('a[href^="/studio/"]')) return;
    try { sessionStorage.setItem(positionKey, String(window.scrollY)); } catch { /* Storage disabled. */ }
});

function updateMap(current, next) {
    // Model guidance can change the height of every preceding row.
    const focused = current.contains(document.activeElement) ? document.activeElement : null;
    const link = focused && Array.from(next.querySelectorAll("a")).find(a => a.href === focused.href);
    const visible = el => {
        const rect = el.getBoundingClientRect();
        return rect.bottom > 0 && rect.top < innerHeight;
    };
    const row = Array.from(current.querySelectorAll(".flow-leads > li")).find(visible);
    const keepFocus = link && visible(focused);
    const anchor = keepFocus ? focused : row;
    const replacement = keepFocus ? link : row && next.querySelector("#" + CSS.escape(row.id));
    const top = anchor?.getBoundingClientRect().top;
    const wasScrolled = scrollY > 0;
    current.replaceWith(next);
    link?.focus({preventScroll: true});
    if (wasScrolled && replacement) window.scrollBy(0, replacement.getBoundingClientRect().top - top);
}

const pendingReview = document.querySelector("[data-review-status]");
if (pendingReview) {
    async function refresh() {
        try {
            const status = await fetch(pendingReview.dataset.reviewStatus, {redirect: "error"});
            if (!status.ok) throw new Error();
            if ((await status.json()).state === "pending") {
                setTimeout(refresh, document.hidden ? 5000 : 1500);
                return;
            }
            const response = await fetch(location.href, {redirect: "error"});
            if (!response.ok) throw new Error();
            const doc = new DOMParser().parseFromString(await response.text(), "text/html");
            const next = doc.querySelector(".input-map");
            if (!next) throw new Error();
            if (next.querySelector("[data-review-status]")) {
                setTimeout(refresh, 1500);
                return;
            }
            updateMap(pendingReview.closest(".input-map"), next);
        } catch {
            const retry = document.createElement("button");
            retry.textContent = "Check again";
            retry.addEventListener("click", () => {
                pendingReview.textContent = "Checking review status…";
                refresh();
            }, {once: true});
            pendingReview.replaceChildren("Could not refresh the review. ", retry);
        }
    }
    setTimeout(refresh, 1200);
}
