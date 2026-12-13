// Applies the saved theme before first paint (loaded with the CSP nonce).
(function () {
  try {
    if (localStorage.getItem("sg-theme") === "light") {
      document.documentElement.classList.add("light");
    }
  } catch (_) {
    /* storage blocked: keep the dark default */
  }
})();
