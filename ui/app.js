// Make the pages behave like an application, not a web page: no context menu, no
// browser shortcuts (reload, find, print, zoom, save, view source), no dragging.
(() => {
  const editable = (t) => t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement;
  document.addEventListener("contextmenu", (e) => e.preventDefault());
  document.addEventListener("dragstart", (e) => e.preventDefault());
  document.addEventListener("dragover", (e) => e.preventDefault());
  document.addEventListener("drop", (e) => e.preventDefault());
  document.addEventListener("selectstart", (e) => { if (!editable(e.target)) e.preventDefault(); });
  document.addEventListener("wheel", (e) => { if (e.ctrlKey) e.preventDefault(); }, { passive: false });
  document.addEventListener("keydown", (e) => {
    const k = e.key.toLowerCase();
    const mod = e.ctrlKey || e.metaKey;
    // keep text editing shortcuts inside inputs (copy/paste/cut/select all/undo)
    if (mod && editable(e.target) && ["a", "c", "v", "x", "z", "y"].includes(k)) return;
    if (
      ["f1", "f3", "f5", "f7", "f11", "f12", "browserback", "browserforward", "browserrefresh"].includes(k) ||
      (mod && ["r", "f", "g", "p", "s", "u", "o", "n", "t", "w", "j", "h", "+", "-", "=", "0", "a"].includes(k)) ||
      (e.altKey && (k === "arrowleft" || k === "arrowright"))
    ) {
      e.preventDefault();
      e.stopPropagation();
    }
  }, true);
  document.addEventListener("auxclick", (e) => e.preventDefault());
  document.addEventListener("click", (e) => { if (e.button !== 0 || e.ctrlKey || e.shiftKey || e.metaKey) { if (e.target.closest("a")) e.preventDefault(); } });
})();
