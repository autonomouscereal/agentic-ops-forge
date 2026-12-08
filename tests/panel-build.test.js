import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { buildIssuePanel } from "../scripts/build-ui.mjs";
import { RESOLVER_KEYS } from "../static/issue-panel/src/panel-model.js";

test("issue panel build is a CSP-safe static bundle that calls the resolver keys", async () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentic-ops-forge-ui-"));
  try {
    const { files } = await buildIssuePanel({ outDir });
    assert.deepEqual([...files].sort(), ["index.html", "panel.css", "panel.js"]);
    for (const file of files) {
      assert.ok(fs.statSync(path.join(outDir, file)).size > 0, `${file} is empty`);
    }

    const html = fs.readFileSync(path.join(outDir, "index.html"), "utf8");
    // Forge Custom UI CSP blocks inline scripts and styles unless the manifest opts in.
    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    assert.equal(scripts.length, 1);
    assert.match(scripts[0][1], /\bsrc="\.\/panel\.js"/);
    assert.equal(scripts[0][2].trim(), "", "inline script content");
    assert.doesNotMatch(html, /<style\b/i);
    assert.doesNotMatch(html, /\sstyle=/i);
    assert.doesNotMatch(html, /\son[a-z]+=/i, "inline event handler");
    assert.doesNotMatch(html, /(?:src|href)="(?:https?:)?\/\//i, "external asset");
    assert.match(html, /href="\.\/panel\.css"/);

    const bundle = fs.readFileSync(path.join(outDir, "panel.js"), "utf8");
    for (const key of Object.values(RESOLVER_KEYS)) {
      assert.ok(bundle.includes(`"${key}"`), `bundle does not invoke ${key}`);
    }
    assert.doesNotMatch(bundle, /\bimport\s*[{*]|\bimport\(/, "bundle must be self-contained");
    assert.doesNotMatch(bundle, /\.innerHTML\s*=/, "panel writes text, never markup");
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
