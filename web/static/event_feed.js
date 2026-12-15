// 每次加载只拥有一个请求、订阅或重试定时器。停止后忽略已排队的回调。
export function createFeed({ request, snapshot, append, status, report,
  open = url => new EventSource(url), schedule = setTimeout, cancel = clearTimeout }) {
  let stop = () => {};

  async function load(filters, live) {
    stop();
    const controller = new AbortController();
    const { signal } = controller;
    let stream, timer, cursor;
    stop = () => {
      controller.abort();
      stream?.close();
      cancel(timer);
      status("");
    };

    const params = new URLSearchParams(filters);
    const history = () => request(`/admin/api/events?${params}`, signal);
    const receive = event => {
      if (event.id <= cursor) return;
      append(event);
      cursor = event.id;
    };

    async function poll() {
      if (signal.aborted) return;
      status("连接中断，已回退轮询");
      try {
        params.set("limit", "200");
        let more;
        do {
          params.set("after_id", cursor);
          const data = await history();
          if (signal.aborted) return;
          data.events.forEach(receive);
          more = data.events.length === 200;
        } while (more);
      } catch (err) {
        if (!signal.aborted) report(err);
      }
      if (!signal.aborted) timer = schedule(connect, 10000);
    }

    function connect() {
      if (signal.aborted) return;
      params.delete("limit");
      params.set("after_id", cursor);
      status("连接中…");
      try {
        stream = open(`/admin/api/events/stream?${params}`);
      } catch {
        return poll();
      }
      const current = stream;
      const active = () => !signal.aborted && stream === current;
      current.addEventListener("hello", () => { if (active()) status("已连接"); });
      current.addEventListener("event", ev => {
        if (active()) receive(JSON.parse(ev.data));
      });
      current.onerror = () => {
        if (!active()) return;
        current.close();
        stream = null;
        return poll();
      };
    }

    try {
      const data = await history();
      if (signal.aborted) return;
      cursor = data.cursor;
      snapshot(data.events);
      if (live) connect();
    } catch (err) {
      if (signal.aborted) return;
      report(err);
      if (live) {
        status("加载失败，稍后重试");
        timer = schedule(() => load(filters, true), 10000);
      }
    }
  }
  return { load, stop: () => stop() };
}
