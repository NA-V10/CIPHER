// Applies the saved colour theme before first paint (kept out of the page so the CSP can forbid inline script).
try { const t = localStorage.getItem("cipher_theme"); if (t === "light" || t === "dark") document.documentElement.dataset.theme = t; } catch { /* storage unavailable */ }
