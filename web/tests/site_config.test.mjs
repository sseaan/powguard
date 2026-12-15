import { test } from "node:test";
import assert from "node:assert/strict";
import { toMillis, changedFields } from "../static/site_config.js";

test("有效期在秒与整数毫秒之间无损往返", () => {
  for (const ms of [1, 1001, 90000, 90123, 86399999, 86400000]) {
    assert.equal(toMillis(String(ms / 1000)), ms);
  }
});

test("改名不覆盖 TTL 和来源列表，显式清空字段可以提交", () => {
  const previous = { name: "a", challenge_ttl_ms: 90001, token_ttl_ms: 33, cors_origins: ["https://example.com"] };
  const edited = { ...previous, name: "b", cors_origins: [...previous.cors_origins] };
  assert.deepEqual(changedFields(previous, edited), { name: "b" });
  assert.deepEqual(changedFields(previous, { ...edited, name: "", cors_origins: [] }), { name: "", cors_origins: [] });
});
