// Tiny blocking script: applies the stored colour scheme before first paint (dark by default).
try {
  const stored = localStorage.getItem("theme");
  const dark = stored !== "light";
  document.documentElement.classList.toggle("dark", dark);
} catch {}
