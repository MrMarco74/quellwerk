// quellwerk-Oberfläche: Kopier-Knopf der Einmal-Anzeige (CSP ohne Inline-JS).
document.addEventListener("click", (ereignis) => {
  const knopf = ereignis.target.closest("[data-kopieren]");
  if (!knopf) return;
  const feld = document.getElementById(knopf.dataset.kopieren);
  if (!feld) return;
  const fertig = () => {
    knopf.textContent = "Kopiert";
  };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(feld.value).then(fertig, () => {
      feld.select();
    });
  } else {
    feld.select();
    if (document.execCommand("copy")) fertig();
  }
});
