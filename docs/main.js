// portzilla v3 — progressive enhancement only.
(() => {
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reduced && "IntersectionObserver" in window) {
    const selectors = [
      ".section-head",
      ".bay-card",
      ".verdict",
      ".method",
      ".platforms",
      ".weight-grid > div",
      ".closing h2",
      ".closing .actions",
    ];
    const observed = [];
    for (const selector of selectors) {
      for (const el of document.querySelectorAll(selector)) {
        if (observed.includes(el)) continue;
        observed.push(el);
        el.classList.add("reveal");
      }
    }
    const io = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (!entry.isIntersecting) continue;
          entry.target.classList.add("is-visible");
          io.unobserve(entry.target);
        }
      },
      { threshold: 0.12, rootMargin: "0px 0px -8% 0px" }
    );
    for (const el of observed) io.observe(el);
  }

  for (const button of document.querySelectorAll("[data-copy]")) {
    button.addEventListener("click", async () => {
      const source = document.querySelector(button.dataset.copy);
      if (!source) return;
      const text = source.textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(source);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        document.execCommand("copy");
        selection.removeAllRanges();
      }
      const previous = button.textContent;
      button.textContent = "copied";
      window.setTimeout(() => {
        button.textContent = previous;
      }, 1500);
    });
  }
})();
