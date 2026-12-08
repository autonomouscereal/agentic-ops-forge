import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { validate } from "@forge/manifest";

import { buildIssuePanel } from "../scripts/build-ui.mjs";
import {
  classifyServiceIntake,
  createApprovalGate,
  decideApprovalGate,
  draftPostmortemEvidence,
  evaluateCicdSecurityRun,
  renderIssuePanel,
  scoreSecurityFinding,
  triageSecurityFinding,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

function createFakeStorage() {
  const data = new Map();
  return {
    async get(k) {
      return data.get(k);
    },
    async set(k, v) {
      data.set(k, v);
    },
  };
}

test("manifest.yml declares required Forge, Rovo Agent, and rovo:mcp modules", () => {
  const manifest = fs.readFileSync(path.join(rootDir, "manifest.yml"), "utf8");
  assert.match(manifest, /nodejs24\.x/);
  assert.match(manifest, /rovo:agent:/);
  assert.match(manifest, /rovo:mcp:/);
  assert.match(manifest, /triage-security-finding/);
  assert.match(manifest, /route-service-intake/);
  assert.match(manifest, /create-approval-gate/);
  assert.match(manifest, /draft-postmortem-evidence/);
});

// Stage manifest.yml, src/ and a fresh Custom UI build in a temp app directory, then run
// the validator that the Forge CLI uses (@forge/manifest, full validation). The validator
// resolves handler files and resource paths relative to the manifest, so the repo's own
// gitignored build directory is never required or touched.
async function validateStagedManifest() {
  const appDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentic-ops-forge-manifest-"));
  try {
    fs.copyFileSync(path.join(rootDir, "manifest.yml"), path.join(appDir, "manifest.yml"));
    fs.cpSync(path.join(rootDir, "src"), path.join(appDir, "src"), { recursive: true });
    await buildIssuePanel({ outDir: path.join(appDir, "static", "issue-panel", "build") });
    return await validate(false, path.join(appDir, "manifest.yml"));
  } finally {
    fs.rmSync(appDir, { recursive: true, force: true });
  }
}

test("manifest.yml passes Forge full manifest validation with the built Custom UI", async () => {
  const result = await validateStagedManifest();
  const problems = (result.errors || []).map((e) => `${e.level} line ${e.line}: ${e.message}`);
  assert.equal(result.success, true, problems.join("\n"));
  assert.deepEqual(problems, []);
});

test("manifest wires the issue panel as Custom UI with a resolver and declared handlers", async () => {
  const result = await validateStagedManifest();
  const manifest = result.manifestObject.typedContent;
  const functions = new Map(manifest.modules.function.map((fn) => [fn.key, fn.handler]));

  const [panel] = manifest.modules["jira:issuePanel"];
  assert.equal(panel.resource, "main");
  assert.deepEqual(panel.resolver, { function: "issuePanelResolver" });
  assert.equal(panel.render, undefined, "render: native would switch the panel to UI Kit");
  assert.equal(panel.viewportSize, undefined, "viewportSize disables automatic iframe resizing");
  assert.equal(panel.function, undefined, "a Custom UI panel uses resolver, not function");

  const resource = manifest.resources.find((r) => r.key === panel.resource);
  assert.equal(resource.path, "static/issue-panel/build");
  assert.ok(fs.existsSync(path.join(rootDir, "static", "issue-panel", "index.html")));

  const referenced = [
    panel.resolver.function,
    ...manifest.modules.action.map((action) => action.function),
  ];
  for (const key of referenced) {
    assert.ok(functions.has(key), `function module '${key}' is referenced but not declared`);
  }

  for (const [key, handler] of functions) {
    const [file, exportName] = handler.split(".");
    const mod = await import(pathToFileURL(path.join(rootDir, "src", `${file}.js`)).href);
    assert.equal(typeof mod[exportName], "function", `${key} -> ${handler} is not an exported function`);
  }

  const actionKeys = manifest.modules.action.map((action) => action.key).sort();
  assert.deepEqual([...manifest.modules["rovo:mcp"][0].tools].sort(), actionKeys);
  assert.deepEqual([...manifest.modules["rovo:agent"][0].actions].sort(), actionKeys);
});

test("triageSecurityFinding prioritizes KEV + exposed findings as Critical", async () => {
  const storage = createFakeStorage();
  const res = await triageSecurityFinding(
    {
      issueKey: "SEC-104",
      scanner: "trivy",
      cveId: "CVE-2026-1234",
      cvssScore: 8.2,
      inKev: true,
      internetExposed: true,
    },
    { storage },
  );
  assert.equal(res.priority, "Critical");
  assert.equal(res.slaHours, 4);
  assert.equal(res.requiresApprovalGate, true);

  const panel = await renderIssuePanel({
    context: { extension: { issue: { key: "SEC-104" } } },
    storage,
  });
  assert.equal(panel.triage.cveId, "CVE-2026-1234");
});

test("classifyServiceIntake routes security incidents and blocks raw secrets", () => {
  const incident = classifyServiceIntake({
    summary: "Suspicious phishing alert in mailbox",
    description: "User reported phishing link and credential prompt.",
  });
  assert.equal(incident.blocked, false);
  assert.equal(incident.ticketClass, "Incident");
  assert.equal(incident.assignmentGroup, "SOC-Tier1");

  const leaked = classifyServiceIntake({
    summary: "API outage",
    description: "Failing with token=ghp_1234567890abcdef1234",
  });
  assert.equal(leaked.blocked, true);
});

test("createApprovalGate fails closed on missing fields or secret leakage", async () => {
  const storage = createFakeStorage();
  const incomplete = await createApprovalGate({ issueKey: "CHG-1" }, { storage });
  assert.equal(incomplete.approved, false);
  assert.equal(incomplete.status, "rejected_incomplete");

  const secretGate = await createApprovalGate(
    {
      issueKey: "CHG-2",
      actionType: "prod_deploy",
      approverGroup: "CAB",
      justification: "Deploy with api_key=supersecret12345",
    },
    { storage },
  );
  assert.equal(secretGate.status, "rejected_sensitive_data");

  const valid = await createApprovalGate(
    {
      issueKey: "CHG-3",
      actionType: "prod_deploy",
      approverGroup: "Platform-Change-Board",
      justification: "Deploy verified hotfix after staging checks.",
    },
    { storage },
  );
  assert.equal(valid.status, "pending_approval");
  assert.equal(valid.highRisk, true);
  assert.equal(valid.approved, false);
});

test("draftPostmortemEvidence outputs structured markdown", async () => {
  const storage = createFakeStorage();
  const doc = await draftPostmortemEvidence(
    {
      issueKey: "INC-42",
      rootCause: "Unbounded variable expansion in shell parser.",
      timeline: "14:05Z spike detected; 15:13Z rollback complete.",
      verificationSteps: "Regression bounds test suite passed.",
    },
    { storage },
  );
  assert.match(doc.markdown, /# Postmortem: INC-42/);
  assert.match(doc.markdown, /Unbounded variable expansion/);
});

test("evaluateCicdSecurityRun normalizes ZAP exit 2, auto-triages KEV, and decideApprovalGate approves", async () => {
  const storage = createFakeStorage();
  const run = await evaluateCicdSecurityRun(
    {
      issueKey: "SEC-200",
      provider: "gitlab",
      repoRef: "autonomouscereal/agentic-ops-forge",
      targetUrl: "https://staging.example.invalid",
      tools: {
        semgrep: { status: "passed", critical: 0, high: 0, medium: 1, low: 0 },
        trivy: {
          critical: 1,
          high: 0,
          topCve: "CVE-2026-9999",
          cvssScore: 9.4,
          inKev: true,
          internetExposed: true,
        },
        owasp_zap: { exitCode: 2, critical: 0, high: 0, medium: 2, low: 1 },
        nuclei: { status: "passed", critical: 0, high: 0, medium: 0, low: 0 },
      },
    },
    { storage },
  );
  assert.equal(run.blocked, false);
  assert.equal(run.gateStatus, "failed");
  assert.equal(run.scanners.owasp_zap.status, "completed_with_findings");
  assert.equal(run.triagePriority, "Critical");
  assert.ok(run.approvalGateId);

  const panelBefore = await renderIssuePanel({
    context: { extension: { issue: { key: "SEC-200" } } },
    storage,
  });
  assert.equal(panelBefore.cicdRun.gateStatus, "failed");
  assert.equal(panelBefore.approvalGate.status, "pending_approval");

  const leaked = await decideApprovalGate(
    {
      issueKey: "SEC-200",
      decision: "approved",
      decidedBy: "cyril",
      reason: "approved with token=ghp_1234567890abcdef1234",
    },
    { storage },
  );
  assert.equal(leaked.ok, false);
  assert.equal(leaked.status, "rejected_sensitive_data");

  const resolved = await decideApprovalGate(
    {
      issueKey: "SEC-200",
      decision: "approved",
      decidedBy: "cyril",
      reason: "Emergency patch verified in staging.",
    },
    { storage },
  );
  assert.equal(resolved.ok, true);
  assert.equal(resolved.approved, true);
  assert.equal(resolved.status, "approved");
});
