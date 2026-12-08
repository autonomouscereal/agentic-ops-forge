import assert from "node:assert/strict";
import test from "node:test";

import {
  classifyServiceIntake,
  createApprovalGate,
  draftPostmortemEvidence,
  scoreSecurityFinding,
} from "../src/index.js";
import {
  describeCicdRun,
  describeGate,
  describeIntake,
  describeTriage,
  formatSla,
  formatTimestamp,
  parseMarkdownBlocks,
  readPostmortemForm,
} from "../static/issue-panel/src/panel-model.js";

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

const rowsOf = (description) => Object.fromEntries(description.rows);

test("formatSla and formatTimestamp are locale-independent", () => {
  assert.equal(formatSla(1), "1 hour");
  assert.equal(formatSla(4), "4 hours");
  assert.equal(formatSla(72), "3 days (72 hours)");
  assert.equal(formatSla(168), "7 days (168 hours)");
  assert.equal(formatSla(undefined), "Not set");
  assert.equal(formatTimestamp("2026-12-08T19:05:33.120Z"), "2026-12-08 19:05 UTC");
  assert.equal(formatTimestamp("not a date"), "");
  assert.equal(formatTimestamp(undefined), "");
});

test("describeTriage renders handler output with a priority tone", () => {
  const empty = describeTriage(null);
  assert.equal(empty.tone, "empty");
  assert.deepEqual(empty.rows, []);

  const critical = describeTriage({
    ...scoreSecurityFinding({
      issueKey: "SEC-104",
      scanner: "trivy",
      cveId: "CVE-2026-1234",
      cvssScore: 8.2,
      inKev: true,
      internetExposed: true,
    }),
    updatedAt: "2026-12-08T19:05:00.000Z",
  });
  assert.equal(critical.tone, "danger");
  assert.equal(critical.summary, "Critical priority, owned by SOC-Incident-Response.");
  const rows = rowsOf(critical);
  assert.equal(rows.CVE, "CVE-2026-1234");
  assert.equal(rows["Fix within"], "4 hours");
  assert.equal(rows["CISA KEV"], "Yes");
  assert.equal(rows["Approval gate required"], "Yes");
  assert.equal(rows.Updated, "2026-12-08 19:05 UTC");

  const high = describeTriage(scoreSecurityFinding({ scanner: "semgrep", cvssScore: 8.5 }));
  assert.equal(high.tone, "warning");
  assert.equal(rowsOf(high).CVE, "None");

  const low = describeTriage(scoreSecurityFinding({ scanner: "semgrep", cvssScore: 2 }));
  assert.equal(low.tone, "neutral");
  assert.equal(rowsOf(low)["Fix within"], "7 days (168 hours)");
});

test("describeIntake covers routed, blocked, unreadable, and missing-text states", () => {
  const change = describeIntake({
    status: "routed",
    ...classifyServiceIntake({
      summary: "Grant admin role",
      description: "Add the SSO admin role for the release engineer.",
      projectKey: "OPS",
    }),
  });
  assert.equal(change.tone, "warning");
  assert.equal(change.summary, "Change routed to IAM-Governance.");
  assert.equal(rowsOf(change)["Approval required"], "Yes");
  assert.equal(rowsOf(change).Consulted, "Platform-Owner");

  const request = describeIntake({
    status: "routed",
    ...classifyServiceIntake({ summary: "New laptop", description: "Need a laptop for a new hire." }),
  });
  assert.equal(request.tone, "neutral");
  assert.equal(request.summary, "Request routed to Service-Desk.");

  const blocked = describeIntake({ status: "blocked", reason: "Sensitive credentials detected." });
  assert.equal(blocked.tone, "danger");
  assert.deepEqual(blocked.rows, [["Reason", "Sensitive credentials detected."]]);

  assert.equal(describeIntake({ status: "unavailable", reason: "HTTP 403" }).tone, "warning");
  assert.equal(describeIntake({ status: "needs_description", reason: "Add text" }).tone, "empty");
  assert.equal(describeIntake({ status: "something_new" }).tone, "empty");
  assert.equal(describeIntake(null).tone, "empty");
});

test("describeGate renders pending, approved, rejected, and missing gates", async () => {
  assert.equal(describeGate(null).tone, "empty");

  const gate = await createApprovalGate(
    {
      issueKey: "CHG-3",
      actionType: "prod_deploy",
      approverGroup: "Platform-Change-Board",
      justification: "Deploy verified hotfix after staging checks.",
    },
    { storage: createFakeStorage() },
  );
  const pending = describeGate(gate);
  assert.equal(pending.tone, "warning");
  assert.equal(pending.summary, "Waiting for Platform-Change-Board to approve prod_deploy.");
  assert.equal(rowsOf(pending).Status, "Pending approval");
  assert.equal(rowsOf(pending)["High-risk action"], "Yes");
  assert.equal(rowsOf(pending)["Gate ID"], gate.gateId);

  const approved = describeGate({ ...gate, approved: true, status: "approved" });
  assert.equal(approved.tone, "success");
  assert.equal(approved.summary, "Approved by Platform-Change-Board.");

  const rejected = describeGate({ approved: false, status: "rejected_sensitive_data" });
  assert.equal(rejected.tone, "danger");
  assert.equal(rejected.summary, "Rejected: justification contained sensitive data");
});

test("parseMarkdownBlocks splits the handler's postmortem markdown into safe blocks", async () => {
  const doc = await draftPostmortemEvidence(
    {
      issueKey: "INC-42",
      rootCause: "Unbounded variable expansion in shell parser.",
      timeline: "14:05Z spike detected\n15:13Z rollback complete",
      verificationSteps: "Regression bounds test suite passed.",
    },
    { storage: createFakeStorage() },
  );

  assert.deepEqual(parseMarkdownBlocks(doc.markdown), [
    { type: "heading", level: 1, text: "Postmortem: INC-42" },
    { type: "heading", level: 2, text: "Root Cause" },
    { type: "paragraph", text: "Unbounded variable expansion in shell parser." },
    { type: "heading", level: 2, text: "Timeline" },
    { type: "paragraph", text: "14:05Z spike detected\n15:13Z rollback complete" },
    { type: "heading", level: 2, text: "Verification Checklist" },
    {
      type: "list",
      items: [{ checked: false, text: "Regression bounds test suite passed." }],
    },
  ]);
});

test("parseMarkdownBlocks keeps markup as literal text and handles checked and plain items", () => {
  assert.deepEqual(parseMarkdownBlocks("- [x] Done\n- [ ] Open\n* plain\n\n<img src=x onerror=alert(1)>"), [
    {
      type: "list",
      items: [
        { checked: true, text: "Done" },
        { checked: false, text: "Open" },
        { checked: null, text: "plain" },
      ],
    },
    { type: "paragraph", text: "<img src=x onerror=alert(1)>" },
  ]);
  assert.deepEqual(parseMarkdownBlocks(""), []);
  assert.deepEqual(parseMarkdownBlocks(undefined), []);
});

test("readPostmortemForm trims input and requires root cause and timeline", () => {
  assert.deepEqual(readPostmortemForm({ rootCause: "  ", timeline: "10:00Z" }), {
    ok: false,
    error: "Enter the root cause and the timeline first.",
  });
  assert.deepEqual(
    readPostmortemForm({ rootCause: " Bad deploy ", timeline: " 10:00Z rollback ", verificationSteps: undefined }),
    { ok: true, payload: { rootCause: "Bad deploy", timeline: "10:00Z rollback", verificationSteps: "" } },
  );
});

test("describeCicdRun formats normalized multi-scanner status and gate tone", () => {
  assert.equal(describeCicdRun(null).tone, "empty");
  const desc = describeCicdRun({
    provider: "gitlab",
    repoRef: "autonomouscereal/agentic-ops-forge",
    branch: "main",
    gateStatus: "failed",
    totals: { critical: 1, high: 2 },
    scanners: {
      semgrep: { status: "passed", critical: 0, high: 0, medium: 0, low: 0 },
      trivy: { status: "completed_with_findings", critical: 1, high: 2, medium: 0, low: 0 },
      owasp_zap: { status: "completed_with_findings", critical: 0, high: 0, medium: 2, low: 1 },
      nuclei: { status: "skipped", critical: 0, high: 0, medium: 0, low: 0 },
    },
    evaluatedAt: "2026-12-08T19:05:00.000Z",
  });
  assert.equal(desc.tone, "danger");
  assert.equal(desc.summary, "CI/CD gate failed: 1 critical, 2 high.");
  const rows = rowsOf(desc);
  assert.equal(rows["OWASP ZAP (DAST)"], "completed_with_findings — C:0 H:0 M:2 L:1");
  assert.equal(rows.Updated || rows.Evaluated, "2026-12-08 19:05 UTC");
});
