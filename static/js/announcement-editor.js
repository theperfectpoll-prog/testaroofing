(() => {
    const form = document.getElementById("announcement-form");
    if (!form) return;
    const fields = form.elements;
    const preview = document.getElementById("announcement-preview");
    const link = document.getElementById("preview-link");
    function update() {
        preview.className = "homepage-announcement theme-" + fields.theme.value;
        document.getElementById("preview-title").textContent = fields.title.value || "Announcement headline";
        document.getElementById("preview-message").textContent = fields.message.value || "Your announcement message will appear here.";
        link.textContent = fields.link_text.value;
        link.hidden = !fields.link_text.value;
    }
    form.addEventListener("input", update);
    form.addEventListener("change", update);
    update();
})();
