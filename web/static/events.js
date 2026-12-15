import { api, el, h, clearAlert, showAlert, outcomeBadge, protocolBadge, fmtTime, fmtDuration, mountNav } from "./app.js";
import { createFeed } from "./event_feed.js";

mountNav("events");
const rows = el("#event-rows");
const streamButton = el("#stream-btn");
let live = false;

function rowFor(e) {
  return h("tr", { "data-id": e.id },
    h("td", { class: "mono nowrap muted", text: fmtTime(e.ts) }),
    h("td", { text: e.site || "—" }), h("td", { text: e.type || "—" }),
    h("td", {}, outcomeBadge(e.outcome)), h("td", {}, protocolBadge(e.protocol)),
    h("td", { class: "mono muted", text: e.reason || "—" }),
    h("td", { class: "num right", text: fmtDuration(e.dur_ms) }));
}

const report = err => showAlert(el("#alert"), err.message);
const feed = createFeed({
  request: (url, signal) => api("GET", url, undefined, signal),
  snapshot(events) {
    clearAlert(el("#alert"));
    rows.replaceChildren(...events.map(rowFor));
    el("#empty").hidden = events.length > 0;
  },
  append(event) {
    rows.prepend(rowFor(event));
    if (rows.children.length > 200) rows.lastElementChild.remove();
    el("#empty").hidden = true;
  },
  status(text) {
    el("#stream-state").textContent = text;
    if (text === "已连接") clearAlert(el("#alert"));
  },
  report,
});

function load() {
  const filters = { site: el("#f-site").value, type: el("#f-type").value };
  return feed.load(filters, live);
}
for (const id of ["#f-site", "#f-type"]) {
  el(id).addEventListener("change", () => {
    rows.replaceChildren();
    el("#empty").hidden = true;
    load();
  });
}
el("#refresh-btn").addEventListener("click", load);
streamButton.addEventListener("click", () => {
  live = !live;
  streamButton.textContent = live ? "停止推送" : "实时推送";
  if (live) load();
  else feed.stop();
});
window.addEventListener("pagehide", feed.stop);
window.addEventListener("pageshow", e => { if (e.persisted) load(); });
api("GET", "/admin/api/sites").then(({ sites }) => {
  for (const { slug } of sites) el("#f-site").append(new Option(slug, slug));
}).catch(report);
load();
