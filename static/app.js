document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy]");

    if (!button) {
        return;
    }

    const value = button.dataset.copy;
    const originalLabel = button.getAttribute("title") || "Copy";

    try {
        await navigator.clipboard.writeText(value);
        button.classList.add("copied");
        button.setAttribute("title", "Copied");

        window.setTimeout(() => {
            button.classList.remove("copied");
            button.setAttribute("title", originalLabel);
        }, 1200);
    } catch {
        button.setAttribute("title", "Copy failed");
    }
});
