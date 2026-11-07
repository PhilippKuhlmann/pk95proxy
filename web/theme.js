// Steht im Kopf der Seite und läuft vor dem ersten Zeichnen, sonst blitzte der falsche Modus auf.
(function () {
  try {
    var theme = localStorage.getItem("proxypanel-theme");
    if (theme === "light" || theme === "dark") document.documentElement.setAttribute("data-theme", theme);
  } catch (e) { /* Ohne Speicher gilt die Einstellung des Systems. */ }
})();
