import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  classifyServiceIntake,
  createApprovalGate,
  draftPostmortemEvidence,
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
