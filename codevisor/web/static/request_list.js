"use strict";
/* The requests of a script run: read, change and send again. All request and answer text only reaches text nodes and
   form values. The server checks a changed request again. */
(() => {
    const panel = document.querySelector("#request-list");
    if (!panel) return;
    const items = panel.querySelector(".request-items");
    const message = panel.querySelector(".request-message");
    const token = document.querySelector('meta[name="codevisor-request-token"]').content;
    const FORM = "application/x-www-form-urlencoded";
    const AUTOMATIC = ["host", "content-length", "transfer-encoding", "connection", "accept-encoding"];
    let busy = false;

    function make(name, attributes = {}, ...children) {
        const node = document.createElement(name);
        for (const [key, value] of Object.entries(attributes)) {
            if (key === "text") node.textContent = value;
            else if (key === "value") node.value = value;
            else node.setAttribute(key, value);
        }
        node.append(...children);
        return node;
    }

    const labelled = (text, field) => make("label", {}, text, field);
    const button = (text, action, kind = "") => {
        const node = make("button", {type: "button", class: "tool " + kind, text});
        node.addEventListener("click", action);
        return node;
    };
    const lines = headers => headers.map(([name, value]) => name + ": " + value).join("\n");

    function parts(note) {
        const url = new URL(note.url, "http://wp/");
        const type = (note.headers.find(([name]) => name.toLowerCase() === "content-type") || ["", ""])[1];
        // http.client sends a body without a type as it is. PHP reads it as a form only with this type.
        const form = type.toLowerCase().startsWith(FORM);
        return {path: url.pathname, form, body: form ? "" : note.body,
                params: [...[...url.searchParams].map(pair => ["query", ...pair]),
                         ...(form ? [...new URLSearchParams(note.body)].map(pair => ["body", ...pair]) : [])],
                headers: note.headers.filter(([name]) => !AUTOMATIC.includes(name.toLowerCase()))};
    }

    function row(place, name, value) {
        const where = make("select", {"aria-label": "Where the parameter is"},
            make("option", {value: "query", text: "URL"}), make("option", {value: "body", text: "Body"}));
        where.value = place;
        const line = make("div", {class: "request-param"}, where,
            make("input", {"aria-label": "Parameter name", value: name, spellcheck: "false", autocomplete: "off"}),
            make("input", {"aria-label": "Parameter value", value, spellcheck: "false", autocomplete: "off"}));
        const remove = button("×", () => line.remove());
        remove.setAttribute("aria-label", "Remove this parameter");
        line.append(remove);
        return line;
    }

    // The request as the form shows it now.
    function read(form) {
        const query = [], body = [];
        for (const line of form.params.children) {
            const [where, name, value] = line.children;
            if (name.value) (where.value === "query" ? query : body).push([name.value, value.value]);
        }
        const headers = form.headers.value.split("\n").filter(line => line.trim()).map(line => {
            const at = line.indexOf(":");
            return at < 1 ? [line.trim(), ""] : [line.slice(0, at).trim(), line.slice(at + 1).trim()];
        });
        const raw = form.raw.value;
        if (body.length && !headers.some(([name]) => name.toLowerCase() === "content-type")) {
            headers.push(["Content-Type", FORM]);
        }
        return {method: form.method.value.trim().toUpperCase(), path: form.path.value.trim(), query, body, raw, headers};
    }

    async function send(form) {
        if (busy) return;
        const now = read(form);
        if (now.body.length && now.raw) {
            message.textContent = "Use body parameters or a raw body, not both.";
            return;
        }
        busy = true;
        message.textContent = "Sending the request…";
        const query = new URLSearchParams(now.query).toString();
        const request = {method: now.method, path: now.path.replace(/[^!-~]/g, encodeURIComponent) + (query ? (now.path.includes("?") ? "&" : "?") + query : ""),
                         headers: now.headers, body: now.body.length ? new URLSearchParams(now.body).toString() : now.raw};
        try {
            const response = await fetch(panel.dataset.url, {
                method: "POST", headers: {"X-Codevisor-Request-Token": token},
                body: new URLSearchParams({action: "send", request: JSON.stringify(request)}),
            });
            const type = response.headers.get("Content-Type") || "";
            const answer = type.startsWith("application/json") ? await response.json()
                : {ok: false, message: "Studio refused the request (HTTP " + response.status + "). Reload the page."};
            message.textContent = answer.message || "";
            if (answer.ok) {
                const node = item(answer.sent, "Sent by you");
                node.open = true;
                items.append(node);
                node.scrollIntoView({block: "nearest"});
            }
        } catch {
            message.textContent = "Studio did not answer.";
        }
        busy = false;
    }

    function python(form) {
        const now = read(form), text = value => JSON.stringify(value);
        const list = pairs => "[" + pairs.map(([name, value]) => "(" + text(name) + ", " + text(value) + ")").join(", ") + "]";
        const rest = [];
        if (now.query.length) rest.push("    params=" + list(now.query));
        if (now.body.length) rest.push("    data=" + list(now.body));
        else if (now.raw) rest.push("    data=" + text(now.raw));
        rest.push("    headers=dict(" + list(now.headers) + ")", "    allow_redirects=False", "    timeout=20");
        return "import requests\n\nanswer = requests.request(" + text(now.method) + ", " + text("http://wp" + now.path) +
            ",\n" + rest.join(",\n") + ")\nprint(answer.status_code, answer.text[:2000])\n";
    }

    async function copy(form) {
        try {
            await navigator.clipboard.writeText(python(form));
            message.textContent = "Copied. Paste it into your script.";
        } catch {
            message.textContent = "The browser did not allow the copy.";
        }
    }

    // The words of a page without its code. A parsed document runs no script and loads nothing.
    function words(source) {
        const page = new DOMParser().parseFromString(source, "text/html");
        for (const node of page.querySelectorAll("script, style, head")) node.remove();
        for (const node of page.querySelectorAll("br, p, div, tr, li, h1, h2, h3, option")) node.append("\n");
        return page.documentElement.textContent.replace(/[^\S\n]+/g, " ").replace(/ ?\n[ \n]*/g, "\n").trim();
    }

    function answerText(note) {
        const box = make("pre", {class: "transcript-code", text: note.response || "(no text)"});
        if (!/<[a-z!][^>]*>/i.test(note.response)) return [box];
        const view = button("Text only", () => {
            const plain = view.textContent === "Text only";
            box.textContent = plain ? words(note.response) || "(no text)" : note.response;
            view.textContent = plain ? "Source" : "Text only";
        });
        return [view, box];
    }

    function item(note, label = "") {
        const found = parts(note), shown = new URL(note.url, "http://wp/");
        const form = {
            method: make("input", {value: note.method, maxlength: "20", autocomplete: "off"}),
            path: make("input", {value: found.path, spellcheck: "false", autocomplete: "off"}),
            params: make("div"),
            headers: make("textarea", {rows: "5", spellcheck: "false", value: lines(found.headers)}),
            raw: make("textarea", {rows: "4", spellcheck: "false", value: found.body}),
        };
        form.params.append(...found.params.map(values => row(...values)));
        const again = button("Send again", () => send(form), "primary");
        const local = shown.hostname === "wp" && !note.body_cut;
        again.disabled = panel.dataset.open !== "true" || !local;
        const hint = panel.dataset.open !== "true" ? "Start the sandbox to send it again."
            : note.body_cut ? "The body is too long to send it again from here."
            : !local ? "This request did not go to the application." : "";
        const request = make("div", {}, make("h3", {text: "Request"}),
            make("div", {class: "request-line"}, labelled("Method", form.method), labelled("Page", form.path)),
            make("strong", {text: "Parameters"}), form.params,
            button("Add parameter", () => form.params.append(row(found.form || note.method === "POST" ? "body" : "query", "", ""))),
            make("details", {}, make("summary", {text: "Headers and raw body"}), labelled("Headers", form.headers),
                labelled("Raw body, when it is not a form", form.raw)),
            make("p", {class: "poc-actions"}, again, button("Copy as Python", () => copy(form)),
                make("small", {text: hint})));
        if (!found.form && found.body) request.querySelector("details").open = true;
        const answer = make("div", {}, make("h3", {text: "Answer"}),
            note.error ? make("p", {class: "notice", text: note.error}) : "",
            make("details", {}, make("summary", {text: "Headers"}),
                make("pre", {class: "transcript-code", text: lines(note.response_headers)})),
            ...answerText(note),
            note.response_cut ? make("small", {text: "The text is cut."}) : "");
        return make("details", {class: "request-item"},
            make("summary", {}, make("strong", {text: note.method}), make("code", {text: shown.pathname + shown.search}),
                make("span", {class: "chip" + (note.status ? "" : " warn"), text: note.status ? "HTTP " + note.status : "No answer"}),
                make("small", {text: note.ms + " ms"}), label ? make("span", {class: "chip", text: label}) : ""),
            make("div", {class: "request-parts"}, request, answer));
    }

    function show(notes) {
        items.replaceChildren(...notes.map(note => item(note)));
        if (!notes.length) items.append(make("p", {text: "No request yet. Run the script to see them."}));
        message.textContent = "";
    }

    document.querySelector("#poc-editor").addEventListener("requests", event => show(event.detail));
    show(JSON.parse(panel.dataset.requests));
})();
