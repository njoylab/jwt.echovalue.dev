(function () {
  var btn = document.querySelector(".theme-toggle");
  if (!btn) return;

  function apply(theme) {
    var light = theme === "light";
    if (light) document.documentElement.setAttribute("data-theme", "light");
    else document.documentElement.removeAttribute("data-theme");
    document.documentElement.style.colorScheme = light ? "light" : "dark";
    btn.setAttribute("aria-pressed", light ? "true" : "false");
    const english = document.documentElement.lang === "en";
    btn.setAttribute("aria-label", light
      ? (english ? "Switch to dark mode" : "Usa il tema scuro")
      : (english ? "Switch to light mode" : "Usa il tema chiaro"));
  }

  apply("dark");
  document.addEventListener("languagechange", () => apply(document.documentElement.dataset.theme));
  btn.addEventListener("click", function () {
    var light = document.documentElement.getAttribute("data-theme") === "light";
    apply(light ? "dark" : "light");
  });
})();
