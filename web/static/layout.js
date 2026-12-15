import { api, setCSRF } from "/static/app.js";
document.getElementById("logout-btn")?.addEventListener("click", async () => {
  try { await api("POST", "/admin/api/logout"); } catch {}
  setCSRF("");
  location.href = "/admin/login";
});
