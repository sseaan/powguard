// 页面的结构化信息只由服务端注入一次；不依赖客户端拼接 HTML。
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const dir = fileURLToPath(new URL("../templates/", import.meta.url));
for (const name of ["login", "overview", "sites", "site_detail", "events", "settings", "layout"]) {
  test(`${name} 模板只引用静态脚本`, () => {
    const html = readFileSync(dir + name + ".html", "utf8");
    assert.match(html, new RegExp(`<script type="module" src="/static/${name}\\.js"></script>`));
    assert.doesNotMatch(html, /<script type="module">\s*import/);
  });
}

test("表格滚动区域有可访问名称并可键盘聚焦", () => {
  for (const name of ["events", "sites"]) {
    const html = readFileSync(dir + name + ".html", "utf8");
    assert.match(html, /class="table-scroll" role="region" aria-label="[^"]+" tabindex="0"/);
    assert.match(html, /<th scope="col">/);
  }
});
