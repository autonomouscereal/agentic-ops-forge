/**
 * Custom UI resolver for the Agentic Ops issue panel (jira:issuePanel, resource "main").
 * Wraps the governance handlers in index.js. The issue key always comes from the Forge
 * invocation context, which the platform guarantees; the browser payload only carries
 * free text and is never trusted for the issue identity.
 */

// Named import: Node ESM maps a CommonJS default import to module.exports, not the class,
// while makeResolver resolves the same way under Node tests and the Forge bundler.
import { makeResolver } from "@forge/resolver";

import {
  classifyServiceIntake,
  containsSensitiveMaterial,
  decideApprovalGate,
  draftPostmortemEvidence,
  evaluateCicdSecurityRun,
  renderIssuePanel,
} from "./index.js";

// Keep in sync with RESOLVER_KEYS in static/issue-panel/src/panel-model.js (tests enforce it).
export const PANEL_RESOLVER_KEYS = Object.freeze({
  state: "getPanelState",
  postmortem: "draftPostmortem",
  decideGate: "decideGate",
  runCicdGate: "runCicdGate",
});

const MISSING_ISSUE = "The panel did not receive an issue from Jira; reopen the issue and try again.";

function issueContext(context) {
  const extension = context?.extension || {};
  return {
    issueKey: String(extension.issue?.key || "").trim(),
    projectKey: String(extension.project?.key || "").trim(),
  };
}

function cleanText(value) {
  return typeof value === "string" ? value.trim() : "";
}

/**
 * Flatten an Atlassian Document Format node (Jira REST v3 description) to plain text.
 * Block nodes end with a newline so keyword matching never joins words across blocks.
 */
export function adfToPlainText(node) {
  if (node === null || node === undefined) return "";
  if (typeof node === "string") return node;
  if (Array.isArray(node)) return node.map(adfToPlainText).join("");
  if (typeof node !== "object") return "";

  switch (node.type) {
    case "text":
      return String(node.text || "");
    case "hardBreak":
      return "\n";
    case "mention":
    case "emoji":
    case "status":
      return String(node.attrs?.text || node.attrs?.shortName || "");
    case "inlineCard":
    case "blockCard":
      return String(node.attrs?.url || "");
    default:
      break;
  }

  const inner = adfToPlainText(node.content || []);
  const isBlock = node.type && node.type !== "doc";
  return isBlock && inner && !inner.endsWith("\n") ? `${inner}\n` : inner;
}

async function fetchIssueFromJira(issueKey) {
  const { asUser, route } = await import("@forge/api");
  const response = await asUser()
    .requestJira(route`/rest/api/3/issue/${issueKey}?fields=summary,description`, {
      headers: { Accept: "application/json" },
    });
  if (!response.ok) {
    throw new Error(`Jira returned HTTP ${response.status} for ${issueKey}.`);
  }
  const body = await response.json();
  return {
    summary: String(body?.fields?.summary || ""),
    description: adfToPlainText(body?.fields?.description),
  };
}

/**
 * Route the current issue's own summary and description through the intake classifier.
 * Uses classifyServiceIntake directly instead of routeServiceIntake so that opening the
 * panel does not write a new intake record to storage on every view.
 */
export async function routeIssueIntake(issueKey, projectKey, fetchIssue) {
  let fields;
  try {
    fields = await fetchIssue(issueKey);
  } catch (err) {
    return { status: "unavailable", reason: `Could not read the issue text: ${err.message}` };
  }

  const summary = cleanText(fields?.summary);
  const description = cleanText(fields?.description);
  if (!summary || !description) {
    return {
      status: "needs_description",
      reason: "Add a summary and a description to this issue to route it.",
    };
  }

  const routed = classifyServiceIntake({ summary, description, projectKey: projectKey || undefined });
  if (routed.blocked) {
    return { status: "blocked", reason: routed.reason };
  }
  return { status: "routed", ...routed };
}

export function createPanelResolvers(deps = {}) {
  const storage = deps.storage;
  const fetchIssue = deps.fetchIssue || fetchIssueFromJira;

  return {
    async [PANEL_RESOLVER_KEYS.state]({ context } = {}) {
      const { issueKey, projectKey } = issueContext(context);
      if (!issueKey) return { ok: false, error: MISSING_ISSUE };

      const [panel, intake] = await Promise.all([
        renderIssuePanel({ context: { extension: { issue: { key: issueKey } } }, storage }),
        routeIssueIntake(issueKey, projectKey, fetchIssue),
      ]);
      return {
        ok: true,
        issueKey,
        triage: panel.triage,
        approvalGate: panel.approvalGate,
        cicdRun: panel.cicdRun,
        postmortem: panel.postmortem,
        intake,
      };
    },

    async [PANEL_RESOLVER_KEYS.decideGate]({ payload, context } = {}) {
      const { issueKey } = issueContext(context);
      if (!issueKey) return { ok: false, error: MISSING_ISSUE };

      const decision = cleanText(payload?.decision).toLowerCase();
      const decidedBy = cleanText(payload?.decidedBy) || "jira-operator";
      const reason = cleanText(payload?.reason);
      if (!["approved", "rejected"].includes(decision) || !reason) {
        return { ok: false, error: "Decision and reason are required." };
      }
      const res = await decideApprovalGate(
        { issueKey, decision, decidedBy, reason },
        { storage },
      );
      if (!res.ok) {
        return { ok: false, error: res.reason };
      }
      return { ok: true, gate: res };
    },

    async [PANEL_RESOLVER_KEYS.runCicdGate]({ payload, context } = {}) {
      const { issueKey } = issueContext(context);
      if (!issueKey) return { ok: false, error: MISSING_ISSUE };

      try {
        const run = await evaluateCicdSecurityRun(
          {
            issueKey,
            provider: cleanText(payload?.provider) || "gitlab",
            repoRef: cleanText(payload?.repoRef) || "autonomouscereal/agentic-ops-forge",
            branch: cleanText(payload?.branch) || "main",
            targetUrl: cleanText(payload?.targetUrl) || undefined,
            requireChange: Boolean(payload?.requireChange),
            tools: payload?.tools,
            toolsJson: typeof payload?.toolsJson === "string" ? payload.toolsJson : undefined,
          },
          { storage },
        );
        if (run.blocked) return { ok: false, error: run.reason };
        return { ok: true, cicdRun: run };
      } catch (err) {
        return { ok: false, error: err.message };
      }
    },

    async [PANEL_RESOLVER_KEYS.postmortem]({ payload, context } = {}) {
      const { issueKey } = issueContext(context);
      if (!issueKey) return { ok: false, error: MISSING_ISSUE };

      const rootCause = cleanText(payload?.rootCause);
      const timeline = cleanText(payload?.timeline);
      const verificationSteps = cleanText(payload?.verificationSteps);
      if (!rootCause || !timeline) {
        return { ok: false, error: "Root cause and timeline are required." };
      }
      if ([rootCause, timeline, verificationSteps].some(containsSensitiveMaterial)) {
        return {
          ok: false,
          error: "Remove secrets, tokens, or keys from the postmortem text before drafting.",
        };
      }

      const doc = await draftPostmortemEvidence(
        { issueKey, rootCause, timeline, verificationSteps },
        { storage },
      );
      return { ok: true, doc };
    },
  };
}

export function createPanelHandler(deps) {
  return makeResolver(createPanelResolvers(deps));
}

export const handler = createPanelHandler();
