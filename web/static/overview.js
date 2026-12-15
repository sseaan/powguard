import { api, el, h, showAlert, badge, protocolBadge, mountNav } from "./app.js";
mountNav("overview");

async function load() {
  try {
    const [sites, stats, chalStats, redeemStats] = await Promise.all([
      api("GET", "/admin/api/sites"),
      api("GET", "/admin/api/stats?days=7"),
      api("GET", "/admin/api/stats?days=7&type=challenge"),
      api("GET", "/admin/api/stats?days=1&type=redeem"),
    ]);
    el("#s-sites").textContent = (sites.sites || []).length;

    const today = chalStats.daily.at(-1);
    el("#s-challenge").textContent = today.count;
    el("#s-challenge-sub").textContent = `pass ${today.pass ?? 0} · fail ${today.fail ?? 0}`;

    const rToday = redeemStats.daily.at(-1);
    el("#s-redeem").textContent = rToday.count;
    el("#s-redeem-sub").textContent = `pass ${rToday.pass ?? 0} · fail ${rToday.fail ?? 0}`;

    const rate = rToday.count > 0 ? Math.round((rToday.pass / rToday.count) * 100) : null;
    el("#s-rate").textContent = rate === null ? "—" : `${rate}%`;

    renderChart(chalStats.daily);
    renderReasons(stats.reasons || {});
    renderSites(sites.sites || []);
  } catch (e) {
    showAlert(el("#alert"), e.message || String(e));
  }
}

function renderChart(daily) {
  const chart = el("#chart"), labels = el("#chart-labels");
  chart.innerHTML = ""; labels.innerHTML = "";
  if (!daily.length) {
    chart.innerHTML = '<div class="empty" style="width:100%">暂无事件</div>';
    return;
  }
  const max = Math.max(...daily.map(d => d.count), 1);
  for (const d of daily) {
    const hPct = (d.count / max) * 100;
    const badPct = d.count > 0 ? ((d.fail + d.blocked + d.limit) / d.count) * 100 : 0;
    const wrap = document.createElement("div");
    wrap.className = "bar-wrap";
    const bar = document.createElement("div");
    bar.className = "bar";
    bar.style.height = `${hPct}%`;
    bar.title = `${d.day} 共 ${d.count} 条，通过 ${d.pass}，失败 ${d.fail}，拦截 ${d.blocked}，限流 ${d.limit}`;
    wrap.setAttribute("role", "img");
    wrap.setAttribute("aria-label", bar.title);
    if (badPct > 0) bar.style.background = `linear-gradient(to top, var(--danger) 0 ${badPct}%, var(--accent) ${badPct}% 100%)`;
    wrap.append(bar);
    chart.append(wrap);
    const lab = document.createElement("div");
    lab.textContent = d.day.slice(5);
    labels.append(lab);
  }
}

function renderReasons(reasons) {
  const tbody = el("#reasons");
  tbody.innerHTML = "";
  const entries = Object.entries(reasons).sort((a, b) => b[1] - a[1]);
  if (!entries.length) {
    tbody.innerHTML = '<tr><td class="empty">7 天内没有未通过事件</td></tr>';
    return;
  }
  for (const [reason, n] of entries) {
    tbody.append(h("tr", {}, h("td", { class: "mono", text: reason || "(空)" }),
      h("td", { class: "num right", text: n })));
  }
}

function renderSites(sites) {
  const tbody = el("#site-list");
  tbody.innerHTML = "";
  if (!sites.length) {
    tbody.innerHTML = '<tr><td colspan="3" class="empty">还没有站点</td></tr>';
    return;
  }
  for (const s of sites) {
    const tr = document.createElement("tr");
    const a = document.createElement("a");
    a.href = `/admin/sites/${s.slug}`;
    a.textContent = s.slug;
    const td0 = document.createElement("td"); td0.append(a);
    const td1 = document.createElement("td"); td1.append(protocolBadge(s.protocol));
    const td2 = document.createElement("td"); td2.append(badge(s.enabled ? "启用" : "停用", s.enabled ? "ok" : "fail"));
    tr.append(td0, td1, td2);
    tbody.append(tr);
  }
}

load();
