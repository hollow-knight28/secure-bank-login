// External file so the CSP can forbid inline scripts.
// Client-side checks are for UX only — the server re-validates everything.
(function () {
  // Show / hide password
  document.querySelectorAll(".pw-toggle").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const input = document.getElementById(btn.dataset.target);
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
      btn.setAttribute("aria-pressed", String(show));
    });
  });

  // Caps Lock warning
  document.querySelectorAll('input[type="password"]').forEach(function (input) {
    const warn = input.closest(".field") && input.closest(".field").querySelector(".caps-warn");
    if (!warn) return;
    ["keydown", "keyup"].forEach(function (ev) {
      input.addEventListener(ev, function (e) {
        if (e.getModifierState) warn.hidden = !e.getModifierState("CapsLock");
      });
    });
  });

  // Password strength meter + rule checklist (register page)
  const pw = document.querySelector(".js-strength");
  if (pw) {
    const bar = document.querySelector(".meter span");
    const rules = {
      len: function (v) { return v.length >= 10; },
      lower: function (v) { return /[a-z]/.test(v); },
      upper: function (v) { return /[A-Z]/.test(v); },
      digit: function (v) { return /\d/.test(v); },
      symbol: function (v) { return /[^A-Za-z0-9]/.test(v); },
    };
    pw.addEventListener("input", function () {
      let score = 0;
      Object.keys(rules).forEach(function (k) {
        const ok = rules[k](pw.value);
        document.querySelector('[data-rule="' + k + '"]').classList.toggle("met", ok);
        if (ok) score++;
      });
      if (pw.value.length >= 14 && score === 5) score = 6;
      bar.style.width = (score / 6) * 100 + "%";
      bar.className = score <= 2 ? "weak" : score <= 4 ? "fair" : "strong";
    });
  }

  // Basic required-field check + prevent double submit
  document.querySelectorAll("form.js-validate").forEach(function (form) {
    const errorEl = form.querySelector(".form-error");
    const submit = form.querySelector('button[type="submit"]');
    form.addEventListener("submit", function (e) {
      const empty = Array.prototype.some.call(
        form.querySelectorAll("input[required]"),
        function (i) { return !i.value.trim(); });
      const confirm = form.querySelector("#confirm");
      if (empty) {
        e.preventDefault();
        errorEl.textContent = "Please fill in all fields.";
        return;
      }
      if (confirm && confirm.value !== form.querySelector("#password").value) {
        e.preventDefault();
        errorEl.textContent = "Passwords do not match.";
        return;
      }
      errorEl.textContent = "";
      submit.disabled = true;
      submit.textContent = "Please wait…";
    });
  });

  // Visible session countdown (server enforces the real timeout)
  const timer = document.querySelector(".session-timer");
  if (timer) {
    let left = parseInt(timer.dataset.seconds, 10);
    const out = timer.querySelector("strong");
    setInterval(function () {
      left = Math.max(0, left - 1);
      const m = Math.floor(left / 60), s = left % 60;
      out.textContent = m + ":" + String(s).padStart(2, "0");
      timer.classList.toggle("expiring", left <= 60);
      if (left === 0) window.location.reload();  // server redirects to login
    }, 1000);
  }
})();
