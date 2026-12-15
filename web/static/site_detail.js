import { api, apiReauth, el, showAlert, confirmAction, mountNav, ensureCSRF } from "./app.js";
import { changedFields, toMillis } from "./site_config.js";
ensureCSRF();
mountNav("sites");

const slug = location.pathname.split("/").filter(Boolean).pop();
const submit = el("#config-form button[type=submit]");
let baseline;

async function loadSite() {
  try {
    const site = await api("GET", `/admin/api/sites/${slug}`);
    el("#site-title").textContent = `站点：${site.name || site.slug}`;
    el("#f-name").value = site.name || "";
    el("#f-protocol").value = site.protocol || "format1";
    el("#f-count").value = site.challenge_count;
    el("#f-size").value = site.challenge_size;
    el("#f-difficulty").value = site.challenge_difficulty;
    el("#f-challenge-ttl").value = site.challenge_ttl_ms / 1000;
    el("#f-token-ttl").value = site.token_ttl_ms / 1000;
    el("#f-enabled").checked = !!site.enabled;
    el("#f-rl-count").value = site.rate_limit_per_window;
    el("#f-rl-window").value = site.rate_limit_window_ms;
    el("#f-cors-all").checked = !!site.cors_allow_all;
    el("#f-cors-origins").value = (site.cors_origins || []).join("\n");
    baseline = readForm();
    submit.disabled = false;
    renderIntegration();
  } catch (e) {
    showAlert(el("#alert"), e.message || String(e));
  }
}

function renderIntegration() {
  const base = (el("#tab-integration").dataset.publicUrl || location.origin).replace(/\/+$/, "");
  const ep = `${base}/${slug}/`;
  el("#i-endpoint").textContent = ep;
  el("#i-twikoo").textContent = [
    `CAPTCHA_PROVIDER=Cap`,
    `CAP_API_ENDPOINT=${ep}`,
    `CAP_SECRET_KEY=<在「密钥」标签页获取>`,
  ].join("\n");
  el("#i-html").textContent = [
    `<script>window.CAP_CUSTOM_WASM_URL = "${base}/static/vendor/cap_wasm_bg.wasm";<\/script>`,
    `<script src="${base}/static/vendor/cap.min.js"><\/script>`,
    ``,
    `<cap-widget data-cap-api-endpoint="${ep}"></cap-widget>`,
  ].join("\n");
  el("#i-assets").textContent = [
    `widget: ${base}/static/vendor/cap.min.js`,
    `wasm:   ${base}/static/vendor/cap_wasm_bg.wasm`,
    `css:    ${base}/static/vendor/cap.css`,
  ].join("\n");
}

// tabs
document.querySelectorAll(".tabs button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tabs button").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    for (const id of ["config", "integration", "secret"]) {
      el(`#tab-${id}`).style.display = id === btn.dataset.tab ? "block" : "none";
    }
  });
});

function readForm() {
  return {
    name: el("#f-name").value.trim(),
    protocol: el("#f-protocol").value,
    challenge_count: Number(el("#f-count").value),
    challenge_size: Number(el("#f-size").value),
    challenge_difficulty: Number(el("#f-difficulty").value),
    challenge_ttl_ms: toMillis(el("#f-challenge-ttl").value),
    token_ttl_ms: toMillis(el("#f-token-ttl").value),
    enabled: el("#f-enabled").checked,
    rate_limit_per_window: Number(el("#f-rl-count").value),
    rate_limit_window_ms: Number(el("#f-rl-window").value),
    cors_allow_all: el("#f-cors-all").checked,
    cors_origins: el("#f-cors-origins").value.split("\n").map(s => s.trim()).filter(Boolean),
  };
}

el("#config-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (submit.disabled) return;
  const current = readForm();
  const changes = changedFields(baseline, current);
  if (!Object.keys(changes).length) return showAlert(el("#alert"), "配置没有变化", "ok");
  submit.disabled = true;
  try {
    const saved = await api("POST", `/admin/api/sites/${slug}`, changes);
    baseline = current;
    el("#site-title").textContent = `站点：${saved.name || saved.slug}`;
    showAlert(el("#alert"), "配置已保存并立即生效", "ok");
  } catch (err) {
    showAlert(el("#alert"), err.message);
  } finally {
    submit.disabled = false;
  }
});

async function reauthAndCall(path) {
  const key = el("#f-reauth").value.trim();
  if (!key) {
    showAlert(el("#alert"), "请先填写 Admin Key 以完成二次认证");
    return null;
  }
  try {
    return await apiReauth("POST", path, key);
  } catch (e) {
    showAlert(el("#alert"), e.message);
    return null;
  }
}

el("#reveal-btn").addEventListener("click", async () => {
  const data = await reauthAndCall(`/admin/api/sites/${slug}/reveal`);
  if (data) el("#secret-out").textContent = data.secret;
});

el("#rotate-btn").addEventListener("click", async () => {
  if (!confirmAction("轮换后旧 secret 立即失效，需同步更新 Twikoo 配置。继续？")) return;
  const data = await reauthAndCall(`/admin/api/sites/${slug}/rotate`);
  if (data) {
    el("#secret-out").textContent = data.secret;
    showAlert(el("#alert"), "已轮换，请立即更新 Twikoo 的 CAP_SECRET_KEY", "ok");
  }
});

el("#delete-btn").addEventListener("click", async () => {
  if (!confirmAction(`软删除 ${slug}？旧 token 与事件仍保留。`)) return;
  try {
    await api("DELETE", `/admin/api/sites/${slug}`);
    location.href = "/admin/sites";
  } catch (e) { showAlert(el("#alert"), e.message); }
});

loadSite();
