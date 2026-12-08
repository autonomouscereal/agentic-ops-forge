import assert from "node:assert/strict";
import test from "node:test";

import { createApprovalGate, triageSecurityFinding } from "../src/index.js";
import {
  PANEL_RESOLVER_KEYS,
  adfToPlainText,
  createPanelHandler,
  createPanelResolvers,
  handler,
  routeIssueIntake,
} from "../src/resolver.js";
import { RESOLVER_KEYS } from "../static/issue-panel/src/panel-model.js";

function createFakeStorage() {
  const data = new Map();
  return {
    data,
    async get(k) {
      return data.get(k);
    },
    async set(k, v) {
      data.set(k, v);
    },
  };
}

function panelContext(issueKey, projectKey = "SEC") {
  return {
    extension: {
      type: "jira:issuePanel",
      issue: { key: issueKey, id: "10001", type: "Bug" },
      project: { key: projectKey, id: "10000", type: "software" },
    },
  };
}

function fakeIssue(summary, description) {
  const calls = [];
  const fetchIssue = async (issueKey) => {
    calls.push(issueKey);
    return { summary, description };
  };
  return { calls, fetchIssue };
}

test("resolver keys match the keys the front end invokes", () => {
  assert.deepEqual({ ...PANEL_RESOLVER_KEYS }, { ...RESOLVER_KEYS });
  assert.deepEqual(
    Object.keys(createPanelResolvers()).sort(),
    Object.values(RESOLVER_KEYS).sort(),
  );
  assert.equal(typeof handler, "function");
});

test("getPanelState returns stored triage and gate plus the issue's own intake route", async () => {
  const storage = createFakeStorage();
  await triageSecurityFinding(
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
  await createApprovalGate(
    {
      issueKey: "SEC-104",
      actionType: "prod_deploy",
      approverGroup: "Platform-Change-Board",
      justification: "Ship the patched base image after staging checks.",
    },
    { storage },
  );
  const { calls, fetchIssue } = fakeIssue(
    "Phishing alert on payroll mailbox",
    "User reported a phishing link with a credential prompt.",
  );

  const resolvers = createPanelResolvers({ storage, fetchIssue });
  const state = await resolvers.getPanelState({
    payload: { issueKey: "OTHER-1" },
    context: panelContext("SEC-104"),
  });

  assert.equal(state.ok, true);
  assert.equal(state.issueKey, "SEC-104");
  assert.deepEqual(calls, ["SEC-104"], "the issue key comes from context, not the payload");
  assert.equal(state.triage.priority, "Critical");
  assert.equal(state.triage.cveId, "CVE-2026-1234");
  assert.equal(state.approvalGate.status, "pending_approval");
  assert.equal(state.approvalGate.highRisk, true);
  assert.equal(state.postmortem, null);
  assert.equal(state.intake.status, "routed");
  assert.equal(state.intake.ticketClass, "Incident");
  assert.equal(state.intake.assignmentGroup, "SOC-Tier1");
  assert.equal(state.intake.projectKey, "SEC");
});

test("getPanelState fails closed without an issue in the Forge context", async () => {
  const storage = createFakeStorage();
  const { calls, fetchIssue } = fakeIssue("Outage", "API is down");
  const resolvers = createPanelResolvers({ storage, fetchIssue });

  const state = await resolvers.getPanelState({ payload: { issueKey: "SEC-104" }, context: {} });
  assert.equal(state.ok, false);
  assert.match(state.error, /did not receive an issue/);
  assert.deepEqual(calls, []);
});

test("intake route reports blocked, missing-description, and unreadable issues", async () => {
  const blocked = await routeIssueIntake(
    "OPS-1",
    "OPS",
    async () => ({ summary: "API outage", description: "Retry with api_key=not-a-real-key-123" }),
  );
  assert.equal(blocked.status, "blocked");
  assert.match(blocked.reason, /Sensitive credentials/);
  assert.equal(blocked.ticketClass, undefined);

  const empty = await routeIssueIntake("OPS-2", "OPS", async () => ({ summary: "Upgrade", description: "" }));
  assert.equal(empty.status, "needs_description");

  const unreadable = await routeIssueIntake("OPS-3", "OPS", async () => {
    throw new Error("Jira returned HTTP 403 for OPS-3.");
  });
  assert.equal(unreadable.status, "unavailable");
  assert.match(unreadable.reason, /HTTP 403/);

  const change = await routeIssueIntake("OPS-4", "", async () => ({
    summary: "Grant admin role",
    description: "Add the SSO admin role for the release engineer.",
  }));
  assert.equal(change.status, "routed");
  assert.equal(change.ticketClass, "Change");
  assert.equal(change.assignmentGroup, "IAM-Governance");
  assert.equal(change.approvalRequired, true);
  assert.equal(change.projectKey, "OPS", "an empty project key falls back to the handler default");
});

test("draftPostmortem drafts markdown for the context issue and getPanelState returns it", async () => {
  const storage = createFakeStorage();
  const { fetchIssue } = fakeIssue("Checkout outage", "Checkout API returned 500s.");
  const resolvers = createPanelResolvers({ storage, fetchIssue });

  const result = await resolvers.draftPostmortem({
    payload: {
      issueKey: "OTHER-9",
      rootCause: "  Connection pool exhausted after config drift.  ",
      timeline: "14:05Z alerts fired\n15:13Z pool size restored",
      verificationSteps: "",
    },
    context: panelContext("INC-42", "OPS"),
  });

  assert.equal(result.ok, true);
  assert.equal(result.doc.issueKey, "INC-42");
  assert.match(result.doc.markdown, /^# Postmortem: INC-42$/m);
  assert.match(result.doc.markdown, /^Connection pool exhausted after config drift\.$/m);
  assert.match(result.doc.markdown, /- \[ \] Verify service health and regression tests pass\./);
  assert.equal(storage.data.has("postmortem:OTHER-9"), false);

  const state = await resolvers.getPanelState({ payload: {}, context: panelContext("INC-42", "OPS") });
  assert.equal(state.postmortem.markdown, result.doc.markdown);
});

test("draftPostmortem rejects missing fields, secrets, and a missing issue without storing", async () => {
  const storage = createFakeStorage();
  const resolvers = createPanelResolvers({ storage, fetchIssue: fakeIssue("x", "y").fetchIssue });
  const context = panelContext("INC-7");

  const missing = await resolvers.draftPostmortem({ payload: { rootCause: "Bad deploy" }, context });
  assert.equal(missing.ok, false);
  assert.match(missing.error, /required/);

  const secret = await resolvers.draftPostmortem({
    payload: { rootCause: "Leaked password: hunter2hunter2", timeline: "10:00Z rotated" },
    context,
  });
  assert.equal(secret.ok, false);
  assert.match(secret.error, /secrets/);

  const nonString = await resolvers.draftPostmortem({
    payload: { rootCause: { text: "object" }, timeline: ["list"] },
    context,
  });
  assert.equal(nonString.ok, false);

  const noIssue = await resolvers.draftPostmortem({
    payload: { rootCause: "Bad deploy", timeline: "10:00Z rollback" },
    context: {},
  });
  assert.equal(noIssue.ok, false);

  assert.equal(storage.data.size, 0);
});

test("handler dispatches through @forge/resolver the way the Forge runtime calls it", async () => {
  const storage = createFakeStorage();
  const { fetchIssue } = fakeIssue("Firewall change", "Open 443 on the prod edge for the new API.");
  const panelHandler = createPanelHandler({ storage, fetchIssue });

  const state = await panelHandler(
    { call: { functionKey: RESOLVER_KEYS.state, payload: undefined }, context: panelContext("CHG-3") },
    { principal: { accountId: "test-account" } },
  );
  assert.equal(state.ok, true);
  assert.equal(state.intake.ticketClass, "Change");
  assert.equal(state.intake.assignmentGroup, "Platform-Change-Board");

  const drafted = await panelHandler(
    {
      call: {
        functionKey: RESOLVER_KEYS.postmortem,
        payload: { rootCause: "Rule order shadowed the allow rule.", timeline: "09:00Z reverted" },
      },
      context: panelContext("CHG-3"),
    },
    {},
  );
  assert.equal(drafted.ok, true);
  assert.match(drafted.doc.markdown, /# Postmortem: CHG-3/);

  await assert.rejects(
    panelHandler({ call: { functionKey: "deleteEverything", payload: {} }, context: panelContext("CHG-3") }, {}),
    /no definition for 'deleteEverything'/,
  );
});

test("adfToPlainText flattens Jira ADF descriptions with a break after each block", () => {
  const doc = {
    type: "doc",
    version: 1,
    content: [
      { type: "paragraph", content: [{ type: "text", text: "Checkout service" }] },
      {
        type: "paragraph",
        content: [
          { type: "text", text: "is " },
          { type: "text", text: "down", marks: [{ type: "strong" }] },
          { type: "hardBreak" },
          { type: "mention", attrs: { id: "abc", text: "@On-Call" } },
        ],
      },
      {
        type: "bulletList",
        content: [
          { type: "listItem", content: [{ type: "paragraph", content: [{ type: "text", text: "rollback" }] }] },
        ],
      },
      { type: "paragraph", content: [{ type: "inlineCard", attrs: { url: "https://status.example.com" } }] },
    ],
  };

  assert.equal(
    adfToPlainText(doc),
    "Checkout service\nis down\n@On-Call\nrollback\nhttps://status.example.com\n",
  );
  assert.equal(adfToPlainText("plain v2 text"), "plain v2 text");
  assert.equal(adfToPlainText(null), "");
  assert.equal(adfToPlainText(42), "");
});

test("runCicdGate and decideGate resolvers enforce context issueKey and update state", async () => {
  const storage = createFakeStorage();
  const { fetchIssue } = fakeIssue("API breach alert", "Critical CVE detected on gateway.");
  const resolvers = createPanelResolvers({ storage, fetchIssue });

  const runRes = await resolvers.runCicdGate({
    payload: {
      issueKey: "HIJACK-9",
      provider: "gitlab",
      repoRef: "autonomouscereal/agentic-ops-forge",
      requireChange: true,
      tools: {
        semgrep: { status: "passed", critical: 0, high: 0, medium: 0, low: 0 },
        trivy: { critical: 1, high: 0, topCve: "CVE-2026-1234", cvssScore: 9.1, inKev: true },
        owasp_zap: { exitCode: 2, medium: 1 },
      },
    },
    context: panelContext("SEC-300", "SEC"),
  });
  assert.equal(runRes.ok, true);
  assert.equal(runRes.cicdRun.issueKey, "SEC-300");
  assert.equal(storage.data.has("cicd:HIJACK-9"), false);

  const approveRes = await resolvers.decideGate({
    payload: { issueKey: "HIJACK-9", decision: "approved", decidedBy: "cyril", reason: "Verified hotfix." },
    context: panelContext("SEC-300", "SEC"),
  });
  assert.equal(approveRes.ok, true);
  assert.equal(approveRes.gate.approved, true);

  const state = await resolvers.getPanelState({ payload: {}, context: panelContext("SEC-300", "SEC") });
  assert.equal(state.cicdRun.gateStatus, "failed");
  assert.equal(state.approvalGate.status, "approved");
  assert.equal(state.approvalGate.decidedBy, "cyril");
});
