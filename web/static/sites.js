import { api, el, h, showAlert, badge, protocolBadge, confirmAction, mountNav, ensureCSRF } from "./app.js";

ensureCSRF();
mountNav("sites");

async function removeSite(slug) {
  if (!confirmAction(`软删除站点 ${slug}？历史事件将保留。`)) return;
  try {
    await api("DELETE", `/admin/api/sites/${slug}`);
    await load();
  } catch (err) {
    showAlert(el("#alert"), err.message);
  }
}

function siteRow(s) {
  const link = h("a", { href: `/admin/sites/${s.slug}`, text: s.slug });
  const status = badge(s.enabled ? "启用" : "停用", s.enabled ? "ok" : "fail");
  const remove = h("button", { class: "danger", text: "删除", "aria-label": `删除 ${s.slug}`,
    onclick: () => removeSite(s.slug) });
  return h("tr", {},
    h("td", {}, link), h("td", { text: s.name || "—" }), h("td", {}, protocolBadge(s.protocol)),
    h("td", { class: "mono muted", text: `c${s.challenge_count} s${s.challenge_size} d${s.challenge_difficulty}` }),
    h("td", {}, status), h("td", {}, remove));
}

async function load() {
  try {
    const { sites } = await api("GET", "/admin/api/sites");
    const rows = sites.map(siteRow);
    if (!rows.length) {
      rows.push(h("tr", {}, h("td", { colspan: 6, class: "empty", text: "还没有站点，先在上面创建一个" })));
    }
    el("#site-rows").replaceChildren(...rows);
  } catch (err) {
    showAlert(el("#alert"), err.message);
  }
}

el("#create-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = {
    slug: el("#c-slug").value.trim(),
    name: el("#c-name").value.trim(),
    protocol: el("#c-protocol").value,
  };
  const button = e.currentTarget.querySelector("button");
  button.disabled = true;
  try {
    const data = await api("POST", "/admin/api/sites", body);
    el("#secret-value").textContent = data.secret;
    el("#secret-modal").style.display = "block";
    el("#c-slug").value = "";
    el("#c-name").value = "";
    await load();
    el("#secret-close").focus();
  } catch (err) {
    showAlert(el("#alert"), err.message);
  } finally {
    button.disabled = false;
  }
});

el("#secret-close").addEventListener("click", () => {
  el("#secret-modal").style.display = "none";
  el("#secret-value").textContent = "";
  el("#c-slug").focus();
});

load();
