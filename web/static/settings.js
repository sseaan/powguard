import { api, el, fmtTime, mountNav, showAlert } from "./app.js";

mountNav("settings");
async function load() {
  try {
    const [settings, { sites }] = await Promise.all([
      api("GET", "/admin/api/settings"), api("GET", "/admin/api/sites"),
    ]);
    el("#i-public").textContent = settings.public_url || `未配置，示例使用 ${location.origin}`;
    el("#i-secure").textContent = settings.cookie_secure ? "开启" : "关闭";
    el("#i-retention").textContent = `${settings.event_retention_days} 天`;
    el("#i-events").textContent = `${settings.event_count} 条`;
    el("#i-sites").textContent = sites.length;
    const v2 = sites.filter(s => s.protocol === "format2").length;
    el("#i-protocols").textContent = `format-1 × ${sites.length - v2} · format-2 × ${v2}`;
    const { sink } = settings;
    el("#i-written").textContent = sink.written;
    el("#i-depth").textContent = sink.queue_depth;
    el("#i-dropped").textContent = sink.dropped;
    el("#i-failed").textContent = sink.write_failed;
    el("#i-last-failure").textContent = fmtTime(sink.last_write_failure_ms);
    el("#i-last-batch").textContent = `${sink.last_batch_us} μs`;
  } catch (err) {
    showAlert(el("#alert"), err.message);
  }
}
load();
