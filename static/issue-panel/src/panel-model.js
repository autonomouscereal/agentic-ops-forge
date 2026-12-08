/**
 * Pure view logic for the Agentic Ops issue panel. No DOM and no @forge/bridge imports,
 * so the Node test runner covers it directly. main.js turns these descriptions into DOM.
 *
 * Each describe* function returns { tone, summary, rows }, where tone is one of
 * "empty" | "neutral" | "success" | "warning" | "danger" and rows is [label, value][].
 */

// Keep in sync with PANEL_RESOLVER_KEYS in src/resolver.js (tests enforce it).
export const RESOLVER_KEYS = Object.freeze({
  state: "getPanelState",
  postmortem: "draftPostmortem",
  decideGate: "decideGate",
  runCicdGate: "runCicdGate",
});

const PRIORITY_TONES = {
  Critical: "danger",
  High: "warning",
  Medium: "neutral",
  Low: "neutral",
};

const GATE_STATUS_LABELS = {
  pending_approval: "Pending approval",
  approved: "Approved",
  rejected_incomplete: "Rejected: incomplete request",
  rejected_sensitive_data: "Rejected: justification contained sensitive data",
  rejected_by_operator: "Rejected by operator",
};

const CICD_TONES = {
  passed: "success",
  needs_review: "warning",
  failed: "danger",
  rejected_sensitive_data: "danger",
};

function yesNo(value) {
  return value ? "Yes" : "No";
}

function listText(values) {
  return Array.isArray(values) && values.length ? values.join(", ") : "None";
}

/** Locale-independent timestamp so the panel and the tests agree: "2026-12-08 19:05 UTC". */
export function formatTimestamp(iso) {
  const date = new Date(iso);
  if (!iso || Number.isNaN(date.getTime())) return "";
  return `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

export function formatSla(hours) {
  const value = Number(hours);
  if (!Number.isFinite(value) || value <= 0) return "Not set";
  if (value < 48) return `${value} ${value === 1 ? "hour" : "hours"}`;
  const days = Math.round((value / 24) * 10) / 10;
  return `${days} days (${value} hours)`;
}

export function describeTriage(triage) {
  if (!triage) {
    return {
      tone: "empty",
      summary:
        "No security triage is recorded for this issue. Ask the Agentic Ops Governance Agent to triage the finding.",
      rows: [],
    };
  }
  const raci = triage.raci || {};
  const rows = [
    ["Scanner", triage.scanner || "unknown"],
    ["CVE", triage.cveId || "None"],
    ["Risk score", `${triage.riskScore ?? "?"} / 100`],
    ["Fix within", formatSla(triage.slaHours)],
    ["CISA KEV", yesNo(triage.inKev)],
    ["Internet exposed", yesNo(triage.internetExposed)],
    ["Responsible", raci.responsible || "Unassigned"],
    ["Accountable", raci.accountable || "Unassigned"],
    ["Approval gate required", yesNo(triage.requiresApprovalGate)],
  ];
  const updated = formatTimestamp(triage.updatedAt);
  if (updated) rows.push(["Updated", updated]);
  return {
    tone: PRIORITY_TONES[triage.priority] || "neutral",
    summary: `${triage.priority || "Unscored"} priority, owned by ${raci.responsible || "an unassigned team"}.`,
    rows,
  };
}

export function describeIntake(intake) {
  if (!intake) {
    return { tone: "empty", summary: "Intake routing is not available for this issue.", rows: [] };
  }
  switch (intake.status) {
    case "routed": {
      const raci = intake.raci || {};
      return {
        tone: intake.approvalRequired ? "warning" : "neutral",
        summary: `${intake.ticketClass} routed to ${intake.assignmentGroup}.`,
        rows: [
          ["Ticket class", intake.ticketClass],
          ["Assignment group", intake.assignmentGroup],
          ["Approval required", yesNo(intake.approvalRequired)],
          ["Accountable", raci.accountable || "Unassigned"],
          ["Consulted", listText(raci.consulted)],
          ["Informed", listText(raci.informed)],
          ["Project", intake.projectKey || "None"],
        ],
      };
    }
    case "blocked":
      return { tone: "danger", summary: "Intake blocked.", rows: [["Reason", intake.reason]] };
    case "unavailable":
      return { tone: "warning", summary: intake.reason, rows: [] };
    case "needs_description":
      return { tone: "empty", summary: intake.reason, rows: [] };
    default:
      return { tone: "empty", summary: "Intake routing returned an unknown status.", rows: [] };
  }
}

export function describeGate(gate) {
  if (!gate) {
    return {
      tone: "empty",
      summary:
        "No approval gate is recorded for this issue. High-risk changes need one before they proceed.",
      rows: [],
    };
  }
  const statusLabel = GATE_STATUS_LABELS[gate.status] || gate.status || "Unknown";
  let tone = "warning";
  if (gate.approved) tone = "success";
  else if (String(gate.status || "").startsWith("rejected")) tone = "danger";

  const rows = [
    ["Status", statusLabel],
    ["Action", gate.actionType || "Unknown"],
    ["High-risk action", yesNo(gate.highRisk)],
    ["Approver group", gate.approverGroup || "Unassigned"],
    ["Justification", gate.justification || "None"],
  ];
  const created = formatTimestamp(gate.createdAt);
  if (created) rows.push(["Created", created]);
  if (gate.decidedBy) rows.push(["Decided by", gate.decidedBy]);
  if (gate.decisionReason) rows.push(["Decision reason", gate.decisionReason]);
  const decided = formatTimestamp(gate.decidedAt);
  if (decided) rows.push(["Decided", decided]);
  if (gate.gateId) rows.push(["Gate ID", gate.gateId]);

  const summary = gate.approved
    ? `Approved by ${gate.decidedBy || gate.approverGroup}.`
    : gate.status === "pending_approval"
      ? `Waiting for ${gate.approverGroup} to approve ${gate.actionType}.`
      : statusLabel;
  return { tone, summary, rows };
}

export function describeCicdRun(run) {
  if (!run) {
    return {
      tone: "empty",
      summary:
        "No CI/CD security scan is linked yet. Ingest a Semgrep/Trivy/OWASP ZAP/Nuclei pipeline run or run a gate check.",
      rows: [],
    };
  }
  const scanners = run.scanners || {};
  const rows = [
    ["Provider", `${run.provider || "gitlab"} (${run.repoRef || "repo"} @ ${run.branch || "main"})`],
    ["Gate status", String(run.gateStatus || "unknown").toUpperCase()],
  ];
  for (const [label, key] of [
    ["Semgrep (SAST)", "semgrep"],
    ["Trivy (SCA/IaC)", "trivy"],
    ["OWASP ZAP (DAST)", "owasp_zap"],
    ["Nuclei (Templates)", "nuclei"],
  ]) {
    const s = scanners[key];
    if (s) {
      rows.push([
        label,
        `${s.status} — C:${s.critical} H:${s.high} M:${s.medium} L:${s.low}`,
      ]);
    }
  }
  const evaluated = formatTimestamp(run.evaluatedAt);
  if (evaluated) rows.push(["Evaluated", evaluated]);
  const counts = run.totals || {};
  return {
    tone: CICD_TONES[run.gateStatus] || "neutral",
    summary: `CI/CD gate ${run.gateStatus}: ${counts.critical ?? 0} critical, ${counts.high ?? 0} high.`,
    rows,
  };
}

/**
 * Split the postmortem markdown into blocks the panel renders with textContent only:
 * { type: "heading", level, text } | { type: "list", items: [{ checked, text }] }
 * | { type: "paragraph", text }. checked is null for plain bullets.
 */
export function parseMarkdownBlocks(markdown) {
  const blocks = [];
  let paragraph = null;
  let list = null;

  const closeOpen = () => {
    paragraph = null;
    list = null;
  };

  for (const rawLine of String(markdown || "").split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    const heading = /^(#{1,6})\s+(.*)$/.exec(line);
    const task = /^\s*[-*]\s+\[( |x|X)\]\s+(.*)$/.exec(line);
    const bullet = task ? null : /^\s*[-*]\s+(.*)$/.exec(line);

    if (!line.trim()) {
      closeOpen();
    } else if (heading) {
      closeOpen();
      blocks.push({ type: "heading", level: heading[1].length, text: heading[2].trim() });
    } else if (task || bullet) {
      paragraph = null;
      if (!list) {
        list = { type: "list", items: [] };
        blocks.push(list);
      }
      list.items.push(
        task
          ? { checked: task[1].toLowerCase() === "x", text: task[2].trim() }
          : { checked: null, text: bullet[1].trim() },
      );
    } else {
      list = null;
      if (paragraph) {
        paragraph.text += `\n${line.trim()}`;
      } else {
        paragraph = { type: "paragraph", text: line.trim() };
        blocks.push(paragraph);
      }
    }
  }
  return blocks;
}

/** Validate the postmortem form before calling the resolver, which validates again. */
export function readPostmortemForm(values) {
  const rootCause = String(values?.rootCause || "").trim();
  const timeline = String(values?.timeline || "").trim();
  const verificationSteps = String(values?.verificationSteps || "").trim();
  if (!rootCause || !timeline) {
    return { ok: false, error: "Enter the root cause and the timeline first." };
  }
  return { ok: true, payload: { rootCause, timeline, verificationSteps } };
}
