// Loaded as an external file so the CSP can forbid inline scripts.
// Client-side checks are for UX only — the server re-validates everything.
(function () {
  const form = document.getElementById("login-form");
  if (!form) return;

  const pw = document.getElementById("password");
  const toggle = document.getElementById("pw-toggle");
  const errorEl = document.getElementById("form-error");
  const submit = document.getElementById("submit-btn");

  toggle.addEventListener("click", function () {
    const show = pw.type === "password";
    pw.type = show ? "text" : "password";
    toggle.textContent = show ? "Hide" : "Show";
    toggle.setAttribute("aria-pressed", String(show));
  });

  form.addEventListener("submit", function (e) {
    const user = document.getElementById("username").value.trim();
    if (!user || !pw.value) {
      e.preventDefault();
      errorEl.textContent = "Please enter both your Customer ID and password.";
      return;
    }
    errorEl.textContent = "";
    submit.disabled = true;          // prevent double-submit
    submit.textContent = "Signing in…";
  });
})();
