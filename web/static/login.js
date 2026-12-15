import { setCSRF, showAlert, el } from "/static/app.js";
const form = el("#login-form");
const alertBox = el("#alert");
form.addEventListener("submit", async (e) => {
  e.preventDefault();
  alertBox.className = "alert";
  const btn = form.querySelector("button");
  btn.disabled = true;
  try {
    const resp = await fetch("/admin/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({ key: el("#key").value }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      showAlert(alertBox, data.error || "登录失败");
      return;
    }
    setCSRF(data.csrf);
    location.href = "/admin";
  } catch (err) {
    showAlert(alertBox, String(err));
  } finally {
    btn.disabled = false;
  }
});
