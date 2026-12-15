import test from "node:test";
import assert from "node:assert/strict";
import { createFeed } from "../static/event_feed.js";

function setup(request) {
  const sources = [], rows = [], timers = new Set(), states = [];
  const feed = createFeed({
    request,
    snapshot(events) { rows.splice(0, rows.length, ...events.map(e => e.id)); },
    append(event) { rows.push(event.id); },
    status(state) { states.push(state); },
    report: assert.fail,
    schedule(fn) { timers.add(fn); return fn; },
    cancel(fn) { timers.delete(fn); },
    open(url) {
      const source = {
        params: new URL(url, "http://localhost").searchParams,
        addEventListener(name, fn) { this[name] = fn; },
        close() { this.closed = true; },
      };
      sources.push(source);
      return source;
    },
  });
  return { feed, sources, rows, timers, states };
}

test("连续断线只保留一次轮询，按 ID 追赶、去重和重连", async () => {
  const { feed, sources, rows, timers, states } = setup(async url => {
    const params = new URL(url, "http://localhost").searchParams;
    assert.equal(params.get("site"), "all");
    assert.equal(params.get("type"), "redeem");
    const after = Number(params.get("after_id"));
    if (!after) return { cursor: 5, events: [{ id: 3 }] };
    const count = after === 6 ? 200 : 1;
    return { events: Array.from({ length: count }, (_, i) => ({ id: after + i + 1 })) };
  });
  await feed.load({ site: "all", type: "redeem" }, true);
  for (let i = 0; i < 3; i++) {
    const s = sources[i];
    assert.equal(s.params.get("type"), "redeem");
    assert.equal(s.params.get("site"), "all");
    assert.equal(Number(s.params.get("after_id")), i ? rows.at(-1) : 5);
    s.hello();
    assert.equal(states.at(-1), "已连接");
    s.event({ data: '{"id":6}' });
    s.event({ data: '{"id":6}' });
    await s.onerror();
    await s.onerror();
    assert.ok(s.closed);
    assert.equal(timers.size, 1);
    assert.match(states.at(-1), /轮询/);
    if (i < 2) {
      const [retry] = timers;
      timers.delete(retry);
      retry();
    }
  }
  assert.deepEqual(rows, [3, ...Array.from({ length: 204 }, (_, i) => 6 + i)]);
  feed.stop();
  assert.equal(timers.size, 0);
});

test("切换筛选后旧请求和回调不能更新页面", async () => {
  let resolveOld, oldSignal;
  const { feed, sources, rows } = setup((url, signal) => {
    if (url.includes("old")) return new Promise(resolve => { resolveOld = resolve; oldSignal = signal; });
    return { events: [{ id: 9 }], cursor: 10 };
  });
  const pending = feed.load({ site: "old" }, true);
  await feed.load({ site: "new" }, true);
  assert.ok(oldSignal.aborted);
  resolveOld({ events: [{ id: 1 }], cursor: 1 });
  await pending;
  assert.equal(sources.length, 1);
  await feed.load({ type: "challenge" }, false);
  assert.ok(sources[0].closed);
  sources[0].event({ data: '{"id":11}' });
  assert.deepEqual(rows, [9]);
});
