(() => {
    const original = document.getElementById("body");
    const format = document.getElementById("body_format");
    const wrapper = document.getElementById("rich-article-editor");
    const editor = document.getElementById("body-editor");
    if (!original || !format || !wrapper || !editor) return;

    // Keep the original legacy text until its contents are actually edited.
    const sync = () => {
        original.value = editor.innerHTML;
        format.value = "html";
    };
    original.hidden = true;
    wrapper.hidden = false;
    editor.addEventListener("input", sync);

    const validLink = value => {
        if (!value || /[\s\\\x00-\x1f]/.test(value)) return false;
        if (value.startsWith("/") && !value.startsWith("//")) return true;
        try {
            const url = new URL(value);
            return ["http:", "https:"].includes(url.protocol);
        } catch { return false; }
    };

    // Rebuild pasted markup with only the supported tags and safe links.
    // The server independently sanitizes everything again before saving.
    const allowed = new Set(["p", "div", "br", "h2", "h3", "h4", "strong", "b",
        "em", "i", "u", "ul", "ol", "li", "blockquote", "a", "hr"]);
    const discard = new Set(["script", "style", "iframe", "object", "embed",
        "svg", "math", "img", "video", "audio", "template", "head"]);
    function cleanNode(node) {
        if (node.nodeType === Node.TEXT_NODE) return document.createTextNode(node.textContent);
        const fragment = document.createDocumentFragment();
        if (node.nodeType !== Node.ELEMENT_NODE) return fragment;
        let tag = node.tagName.toLowerCase();
        if (discard.has(tag)) return fragment;
        if (tag === "h1") tag = "h2";
        const hasSafeLink = tag === "a" && validLink(node.getAttribute("href"));
        const dest = allowed.has(tag) && (tag !== "a" || hasSafeLink) ? document.createElement(tag) : fragment;
        if (hasSafeLink) dest.setAttribute("href", node.getAttribute("href"));
        for (const child of node.childNodes) dest.append(cleanNode(child));
        // Preserve simple inline emphasis used by rich clipboard sources.
        if (tag === "span") {
            const styles = node.style;
            let result = dest;
            for (const [condition, name] of [
                [/^(bold|[6-9]00)$/.test(styles.fontWeight), "strong"],
                [styles.fontStyle === "italic", "em"],
                [styles.textDecorationLine.includes("underline") || styles.textDecoration.includes("underline"), "u"]
            ]) {
                if (condition) {
                    const element = document.createElement(name);
                    element.append(result);
                    result = element;
                }
            }
            return result;
        }
        return dest;
    }
    editor.addEventListener("paste", event => {
        event.preventDefault();
        const clipboard = event.clipboardData;
        if (!clipboard) return;
        const html = clipboard.getData("text/html");
        const output = document.createElement("div");
        if (html) {
            const doc = new DOMParser().parseFromString(html, "text/html");
            for (const node of doc.body.childNodes) output.append(cleanNode(node));
        } else {
            for (const line of clipboard.getData("text/plain").split(/\r?\n/)) {
                const p = document.createElement("p");
                p.textContent = line;
                if (!line) p.append(document.createElement("br"));
                output.append(p);
            }
        }
        const selected = window.getSelection();
        // Clearing a formatted heading can leave an empty H2/H3 wrapper.
        // Replace an empty editor (or its entire selection) rather than
        // nesting a whole pasted article inside that formatting.
        if (!editor.textContent.trim() ||
            (selected && !selected.isCollapsed &&
             editor.contains(selected.anchorNode) && editor.contains(selected.focusNode) &&
             selected.toString().trim() === editor.textContent.trim())) {
            editor.replaceChildren(...output.childNodes);
            const end = document.createRange();
            end.selectNodeContents(editor);
            end.collapse(false);
            selected.removeAllRanges();
            selected.addRange(end);
        } else if (!document.execCommand("insertHTML", false, output.innerHTML)) {
            const selection = window.getSelection();
            if (selection.rangeCount && editor.contains(selection.anchorNode)) {
                const range = selection.getRangeAt(0);
                range.deleteContents();
                const fragment = document.createDocumentFragment();
                while (output.firstChild) fragment.append(output.firstChild);
                const last = fragment.lastChild;
                range.insertNode(fragment);
                if (last) {
                    range.setStartAfter(last);
                    range.collapse(true);
                    selection.removeAllRanges();
                    selection.addRange(range);
                }
            }
        }
        sync();
    });
    // Prevent dragging HTML/files into the editor outside the paste filter.
    editor.addEventListener("drop", event => event.preventDefault());

    const toolbar = wrapper.querySelector(".rich-article-toolbar");
    const commandButtons = [...toolbar.querySelectorAll("[data-command]")];
    for (const button of commandButtons) {
        button.addEventListener("mousedown", event => event.preventDefault());
        button.addEventListener("click", () => {
            editor.focus();
            const selection = window.getSelection();
            if (!selection.anchorNode || !editor.contains(selection.anchorNode)) return;
            let value = button.dataset.value || null;
            if (button.dataset.command === "createLink") {
                if (selection.isCollapsed) {
                    window.alert("Select the text you want to turn into a link first.");
                    return;
                }
                value = window.prompt("Enter a link (https://... or /contact):", "https://");
                if (value === null) return;
                if (!validLink(value)) {
                    window.alert("Enter a valid website URL or same-site path.");
                    return;
                }
            }
            document.execCommand(button.dataset.command, false, value);
            sync();
        });
    }
    const preview = document.getElementById("article-editor-preview");
    preview.addEventListener("click", () => {
        const enabled = editor.contentEditable === "true";
        editor.contentEditable = enabled ? "false" : "true";
        wrapper.classList.toggle("is-preview", enabled);
        preview.textContent = enabled ? "Return to Editing" : "Preview";
        preview.setAttribute("aria-pressed", String(enabled));
        for (const button of commandButtons) button.disabled = enabled;
    });

    const status = document.getElementById("publication_status");
    const timeField = document.getElementById("publication-time-field");
    const date = document.getElementById("publication_time");
    const save = document.getElementById("article-save-button");
    const clearDate = document.getElementById("clear-publication-time");
    function updateStatus() {
        const isDraft = status.value === "draft";
        const scheduled = isDraft && Boolean(date.value);
        timeField.hidden = !isDraft;
        date.disabled = !isDraft;
        date.required = false;
        clearDate.hidden = !scheduled;
        save.textContent = scheduled ? "Save Scheduled Article" :
            isDraft ? "Save Draft" : "Save & Publish";
    }
    status.addEventListener("change", updateStatus);
    date.addEventListener("input", updateStatus);
    date.addEventListener("change", updateStatus);
    clearDate.addEventListener("click", () => {
        date.value = "";
        updateStatus();
        date.focus();
    });
    updateStatus();
})();
