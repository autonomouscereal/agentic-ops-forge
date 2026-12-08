/**
 * Core Agentic Ops governance handlers for Atlassian Forge, Rovo Agent, and rovo:mcp.
 * Ported from Cyril Blyseth's Agentic-IT control plane patterns (no client data).
 */

const SECRET_PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/i,
  /\b(?:ghp|gho|github_pat|xoxb|xoxp|sk|AKIA)[_-]?[A-Za-z0-9]{12,}\b/,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
  /\b(?:password|passwd|api[_-]?key|secret|token)\s*[:=]\s*\S+/i,
];

const HIGH_RISK_ACTIONS = new Set([
  "iam_grant",
  "prod_deploy",
  "firewall_rule",
  "quarantine_host",
  "secret_rotate",
  "delete_resource",
]);

export function containsSensitiveMaterial(text) {
  const value = String(text || "");
  return SECRET_PATTERNS.some((re) => re.test(value));
}

function createMemoryStore() {
  const map = new Map();
  return {
    async get(key) {
      return map.get(key);
    },
    async set(key, value) {
      map.set(key, value);
    },
  };
}

async function resolveStorage(customStorage) {
  if (customStorage) return customStorage;
  try {
    const forgeApi = await import("@forge/api");
    if (forgeApi.storage) return forgeApi.storage;
  } catch {
    // Local unit test execution without Forge runtime falls back cleanly.
  }
  return createMemoryStore();
}

export function scoreSecurityFinding(input) {
  const scanner = String(input?.scanner || "unknown").toLowerCase();
  const cvss = Number.isFinite(Number(input?.cvssScore))
    ? Math.max(0, Math.min(10, Number(input.cvssScore)))
    : 5.0;
  const inKev = Boolean(input?.inKev);
  const internetExposed = Boolean(input?.internetExposed);

  let score = cvss * 8;
  if (inKev) score += 25;
  if (internetExposed) score += 15;
  if (scanner === "nuclei" || scanner === "zap") score += 5;

  const clamped = Math.min(100, Math.round(score));
  let priority = "Medium";
  let slaHours = 72;
  let ownerTeam = "AppSec-Triage";

  if (clamped >= 85 || inKev) {
    priority = "Critical";
    slaHours = 4;
    ownerTeam = internetExposed ? "SOC-Incident-Response" : "Platform-Security";
  } else if (clamped >= 65) {
    priority = "High";
    slaHours = 24;
    ownerTeam = scanner === "trivy" ? "Platform-Infra" : "AppSec-Triage";
  } else if (clamped < 40) {
    priority = "Low";
    slaHours = 168;
  }

  return {
    issueKey: input?.issueKey || "UNBOUND",
    scanner,
    cveId: input?.cveId || null,
    priority,
    riskScore: clamped,
    slaHours,
    inKev,
    internetExposed,
    raci: {
      responsible: ownerTeam,
      accountable: "Security-Engineering-Lead",
      consulted: ["Service-Owner", "Release-Engineering"],
      informed: ["IT-Operations"],
    },
    requiresApprovalGate: priority === "Critical" || internetExposed,
  };
}

export function classifyServiceIntake(input) {
  const summary = String(input?.summary || "").trim();
  const description = String(input?.description || "").trim();
  if (!summary || !description) {
    throw new Error("Both summary and description are required for intake routing.");
  }
  if (containsSensitiveMaterial(`${summary}\n${description}`)) {
    return {
      blocked: true,
      reason: "Sensitive credentials or tokens detected in intake payload; redact and use secure intake.",
    };
  }

  const text = `${summary} ${description}`.toLowerCase();
  let ticketClass = "Request";
  let assignmentGroup = "Service-Desk";
  let approvalRequired = false;

  if (/\b(outage|down|breach|phish|malware|exploit|500|alert|incident|compromise)\b/.test(text)) {
    ticketClass = "Incident";
    assignmentGroup = /\b(phish|breach|malware|exploit|cve|wazuh|siem|alert)\b/.test(text)
      ? "SOC-Tier1"
      : "NOC-Operations";
  } else if (/\b(firewall|vpn|iam|role|admin|prod|deploy|certificate|dns|upgrade|change)\b/.test(text)) {
    ticketClass = "Change";
    assignmentGroup = /\b(iam|role|admin|access|sso|oidc)\b/.test(text)
      ? "IAM-Governance"
      : "Platform-Change-Board";
    approvalRequired = true;
  }

  return {
    blocked: false,
    projectKey: input?.projectKey || "OPS",
    ticketClass,
    assignmentGroup,
    approvalRequired,
    raci: {
      responsible: assignmentGroup,
      accountable: ticketClass === "Change" ? "Change-Advisory-Owner" : "Operations-Lead",
      consulted: ticketClass === "Incident" ? ["Security-OnCall"] : ["Platform-Owner"],
      informed: ["Requester"],
    },
  };
}

export async function triageSecurityFinding(payload, context = {}) {
  const result = scoreSecurityFinding(payload);
  const store = await resolveStorage(context.storage);
  await store.set(`triage:${result.issueKey}`, {
    ...result,
    updatedAt: new Date().toISOString(),
  });
  return result;
}

export async function routeServiceIntake(payload, context = {}) {
  const result = classifyServiceIntake(payload);
  const store = await resolveStorage(context.storage);
  await store.set(`intake:${Date.now()}`, result);
  return result;
}

export async function createApprovalGate(payload, context = {}) {
  const issueKey = String(payload?.issueKey || "").trim();
  const actionType = String(payload?.actionType || "").trim();
  const approverGroup = String(payload?.approverGroup || "").trim();
  const justification = String(payload?.justification || "").trim();

  if (!issueKey || !actionType || !approverGroup || !justification) {
    return {
      approved: false,
      status: "rejected_incomplete",
      reason: "issueKey, actionType, approverGroup, and justification are mandatory.",
    };
  }
  if (containsSensitiveMaterial(justification)) {
    return {
      approved: false,
      status: "rejected_sensitive_data",
      reason: "Approval justification cannot contain raw secrets or tokens.",
    };
  }

  const gate = {
    gateId: `gate-${issueKey}-${Date.now()}`,
    issueKey,
    actionType,
    highRisk: HIGH_RISK_ACTIONS.has(actionType),
    approverGroup,
    justification,
    status: "pending_approval",
    approved: false,
    createdAt: new Date().toISOString(),
  };
  const store = await resolveStorage(context.storage);
  await store.set(`gate:${issueKey}`, gate);
  return gate;
}

export async function draftPostmortemEvidence(payload, context = {}) {
  const issueKey = String(payload?.issueKey || "").trim();
  const rootCause = String(payload?.rootCause || "").trim();
  const timeline = String(payload?.timeline || "").trim();
  if (!issueKey || !rootCause || !timeline) {
    throw new Error("issueKey, rootCause, and timeline are required.");
  }
  const verification = String(payload?.verificationSteps || "Verify service health and regression tests pass.").trim();
  const doc = {
    issueKey,
    title: `Postmortem Evidence: ${issueKey}`,
    markdown: [
      `# Postmortem: ${issueKey}`,
      "",
      "## Root Cause",
      rootCause,
      "",
      "## Timeline",
      timeline,
      "",
      "## Verification Checklist",
      `- [ ] ${verification}`,
    ].join("\n"),
    generatedAt: new Date().toISOString(),
  };
  const store = await resolveStorage(context.storage);
  await store.set(`postmortem:${issueKey}`, doc);
  return doc;
}

const SCANNER_KEYS = ["semgrep", "trivy", "owasp_zap", "nuclei"];

function nonNegInt(value) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.trunc(n) : 0;
}

/** Normalize one scanner entry following Agentic-IT CI/CD contract (ZAP exit code 2 != error). */
function normalizeScannerEntry(scanner, raw = {}) {
  const counts = {
    critical: nonNegInt(raw.critical),
    high: nonNegInt(raw.high),
    medium: nonNegInt(raw.medium),
    low: nonNegInt(raw.low),
  };
  const exitCode = raw.exitCode ?? raw.exit_code;
  let status = String(raw.status || "").toLowerCase();
  if (scanner === "owasp_zap" && Number(exitCode) === 2) {
    status = "completed_with_findings";
  } else if (!status) {
    if (raw.skipped) status = "skipped";
    else if (raw.error || (Number.isFinite(Number(exitCode)) && Number(exitCode) !== 0)) status = "needs_review";
    else if (counts.critical + counts.high + counts.medium + counts.low > 0) status = "completed_with_findings";
    else status = "passed";
  }
  return {
    scanner,
    status,
    exitCode: Number.isFinite(Number(exitCode)) ? Number(exitCode) : null,
    ...counts,
    topCve: raw.topCve ? String(raw.topCve).trim() : null,
    cvssScore: Number.isFinite(Number(raw.cvssScore)) ? Number(raw.cvssScore) : null,
    inKev: Boolean(raw.inKev),
    internetExposed: Boolean(raw.internetExposed),
  };
}

export async function evaluateCicdSecurityRun(payload, context = {}) {
  const issueKey = String(payload?.issueKey || "").trim();
  if (!issueKey) {
    throw new Error("issueKey is required for CI/CD security gate evaluation.");
  }
  const summaryText = JSON.stringify({
    provider: payload?.provider,
    repoRef: payload?.repoRef,
    branch: payload?.branch,
    targetUrl: payload?.targetUrl,
  });
  if (containsSensitiveMaterial(summaryText)) {
    return {
      blocked: true,
      gateStatus: "rejected_sensitive_data",
      reason: "Sensitive tokens detected in CI/CD run metadata; scrub before ingestion.",
    };
  }

  let toolsInput = payload?.tools;
  if (!toolsInput && typeof payload?.toolsJson === "string") {
    try {
      toolsInput = JSON.parse(payload.toolsJson);
    } catch {
      throw new Error("toolsJson must be valid JSON.");
    }
  }
  toolsInput = toolsInput || {};
  const scanners = {};
  let totalCritical = 0;
  let totalHigh = 0;
  let needsReview = false;
  let topCandidate = null;

  for (const key of SCANNER_KEYS) {
    const raw = toolsInput[key];
    const entry = !raw && (key === "owasp_zap" || key === "nuclei") && !payload?.targetUrl
      ? normalizeScannerEntry(key, { status: "skipped" })
      : normalizeScannerEntry(key, raw || {});
    scanners[key] = entry;
    totalCritical += entry.critical;
    totalHigh += entry.high;
    if (entry.status === "needs_review" || entry.status === "error") needsReview = true;
    const weight = entry.critical * 100 + entry.high * 10 + (entry.inKev ? 50 : 0);
    if (weight > 0 && (!topCandidate || weight > topCandidate.weight)) {
      topCandidate = { weight, entry };
    }
  }

  let gateStatus = "passed";
  if (totalCritical > 0 || totalHigh > 0) gateStatus = "failed";
  else if (needsReview) gateStatus = "needs_review";

  const store = await resolveStorage(context.storage);
  let triage = null;
  if (topCandidate) {
    const e = topCandidate.entry;
    const derivedCvss = e.cvssScore ?? (e.critical > 0 ? 9.1 : 7.5);
    triage = await triageSecurityFinding(
      {
        issueKey,
        scanner: e.scanner,
        cveId: e.topCve,
        cvssScore: derivedCvss,
        inKev: e.inKev,
        internetExposed: e.internetExposed || Boolean(payload?.targetUrl),
      },
      { storage: store },
    );
  }

  let approvalGate = null;
  if (payload?.requireChange || gateStatus !== "passed") {
    approvalGate = await createApprovalGate(
      {
        issueKey,
        actionType: "prod_deploy",
        approverGroup: "Platform-Change-Board",
        justification: `CI/CD gate ${gateStatus} (${totalCritical} critical, ${totalHigh} high across ${payload?.repoRef || "repo"}).`,
      },
      { storage: store },
    );
  }

  const runRecord = {
    blocked: false,
    issueKey,
    provider: String(payload?.provider || "gitlab").toLowerCase(),
    repoRef: String(payload?.repoRef || "unknown/repo").trim(),
    branch: String(payload?.branch || "main").trim(),
    targetUrl: payload?.targetUrl ? String(payload.targetUrl).trim() : null,
    gateStatus,
    totals: { critical: totalCritical, high: totalHigh },
    scanners,
    triagePriority: triage?.priority || null,
    approvalGateId: approvalGate?.gateId || null,
    evaluatedAt: new Date().toISOString(),
  };
  await store.set(`cicd:${issueKey}`, runRecord);
  return runRecord;
}

export async function decideApprovalGate(payload, context = {}) {
  const issueKey = String(payload?.issueKey || "").trim();
  const decision = String(payload?.decision || "").trim().toLowerCase();
  const decidedBy = String(payload?.decidedBy || "").trim();
  const reason = String(payload?.reason || "").trim();

  if (!issueKey || !["approved", "rejected"].includes(decision) || !decidedBy || !reason) {
    return {
      ok: false,
      status: "rejected_incomplete",
      reason: "issueKey, decision (approved|rejected), decidedBy, and reason are mandatory.",
    };
  }
  if (containsSensitiveMaterial(`${decidedBy}\n${reason}`)) {
    return {
      ok: false,
      status: "rejected_sensitive_data",
      reason: "Decision metadata cannot contain raw secrets or tokens.",
    };
  }

  const store = await resolveStorage(context.storage);
  const existing = await store.get(`gate:${issueKey}`);
  if (!existing) {
    return { ok: false, status: "missing_gate", reason: `No approval gate recorded for ${issueKey}.` };
  }

  const approved = decision === "approved";
  const updated = {
    ...existing,
    approved,
    status: approved ? "approved" : "rejected_by_operator",
    decidedBy,
    decisionReason: reason,
    decidedAt: new Date().toISOString(),
  };
  await store.set(`gate:${issueKey}`, updated);
  return { ok: true, ...updated };
}

export async function renderIssuePanel(req = {}) {
  const issueKey = req?.context?.extension?.issue?.key || "UNKNOWN";
  const store = await resolveStorage(req?.storage);
  const [triage, gate, cicdRun, postmortem] = await Promise.all([
    store.get(`triage:${issueKey}`),
    store.get(`gate:${issueKey}`),
    store.get(`cicd:${issueKey}`),
    store.get(`postmortem:${issueKey}`),
  ]);
  return {
    issueKey,
    triage: triage || null,
    approvalGate: gate || null,
    cicdRun: cicdRun || null,
    postmortem: postmortem || null,
  };
}
