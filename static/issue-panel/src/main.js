/**
 * Agentic Ops issue panel (Forge Custom UI). DOM glue only: data comes from the
 * resolver through @forge/bridge invoke, view logic lives in panel-model.js, and every
 * value is written with textContent so resolver data can never inject markup.
 */

import { invoke, view } from "@forge/bridge";

import {
  RESOLVER_KEYS,
  describeCicdRun,
  describeGate,
  describeIntake,
  describeTriage,
  formatTimestamp,
  parseMarkdownBlocks,
  readPostmortemForm,
} from "./panel-model.js";

const byId = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function setMessage(target, text, tone = "") {
  target.textContent = text;
  target.dataset.tone = tone;
  target.hidden = !text;
}

function renderSection(target, description) {
  target.replaceChildren();
  target.dataset.tone = description.tone;
  target.append(el("p", "summary", description.summary));
  if (description.rows.length) {
    const list = el("dl", "rows");
    for (const [label, value] of description.rows) {
      list.append(el("dt", "", label), el("dd", "", String(value)));
    }
    target.append(list);
  }
}

function renderMarkdown(target, markdown) {
  target.replaceChildren();
  for (const block of parseMarkdownBlocks(markdown)) {
    if (block.type === "heading") {
      // Section titles are h2, so markdown "#" renders as h3.
      target.append(el(`h${Math.min(6, block.level + 2)}`, "md-heading", block.text));
    } else if (block.type === "list") {
      const list = el("ul", "md-list");
      for (const item of block.items) {
        const row = el("li", item.checked === null ? "" : "task");
        if (item.checked !== null) {
          const box = el("input");
          box.type = "checkbox";
          box.disabled = true;
          box.checked = item.checked;
          box.setAttribute("aria-label", item.checked ? "Done" : "Not done");
          row.append(box, " ");
        }
        row.append(item.text);
        list.append(row);
      }
      target.append(list);
    } else {
      target.append(el("p", "md-paragraph", block.text));
    }
  }
}

function showPostmortem(doc) {
  renderMarkdown(byId("postmortem-rendered"), doc.markdown);
  byId("postmortem-source").textContent = doc.markdown;
  const generated = formatTimestamp(doc.generatedAt);
  byId("postmortem-meta").textContent = generated ? `Generated ${generated}` : "";
  byId("postmortem-output").hidden = false;
}

async function loadState() {
  const status = byId("status");
  const refresh = byId("refresh");
  refresh.disabled = true;
  setMessage(status, "Loading governance data...");
  try {
    const state = await invoke(RESOLVER_KEYS.state);
    if (!state?.ok) {
      setMessage(status, state?.error || "The panel could not load this issue.", "danger");
      return;
    }
    byId("issue-key").textContent = state.issueKey;
    renderSection(byId("triage-body"), describeTriage(state.triage));
    renderSection(byId("intake-body"), describeIntake(state.intake));
    renderSection(byId("cicd-body"), describeCicdRun(state.cicdRun));
    renderSection(byId("gate-body"), describeGate(state.approvalGate));
    byId("gate-controls").hidden = state.approvalGate?.status !== "pending_approval";
    if (state.postmortem?.markdown) showPostmortem(state.postmortem);
    setMessage(status, "");
  } catch (err) {
    setMessage(status, `Could not load governance data: ${err?.message || err}`, "danger");
  } finally {
    refresh.disabled = false;
  }
}

async function draftPostmortem(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const message = byId("form-message");
  const submit = byId("draft-postmortem");

  const parsed = readPostmortemForm({
    rootCause: form.elements.rootCause.value,
    timeline: form.elements.timeline.value,
    verificationSteps: form.elements.verificationSteps.value,
  });
  if (!parsed.ok) {
    setMessage(message, parsed.error, "danger");
    return;
  }

  submit.disabled = true;
  setMessage(message, "Drafting postmortem evidence...");
  try {
    const result = await invoke(RESOLVER_KEYS.postmortem, parsed.payload);
    if (!result?.ok) {
      setMessage(message, result?.error || "Drafting failed.", "danger");
      return;
    }
    showPostmortem(result.doc);
    setMessage(message, "Draft saved to this issue's app storage.", "success");
  } catch (err) {
    setMessage(message, `Drafting failed: ${err?.message || err}`, "danger");
  } finally {
    submit.disabled = false;
  }
}

async function handleGateDecision(decision) {
  const gateMsg = byId("gate-message");
  const reason = (byId("gate-reason").value || "").trim() || (
    decision === "approved"
      ? "Verified fix and staging checks pass."
      : "Blocked until Critical/High findings are remediated."
  );
  setMessage(gateMsg, `Recording ${decision} decision...`);
  try {
    const res = await invoke(RESOLVER_KEYS.decideGate, { decision, reason });
    if (!res?.ok) {
      setMessage(gateMsg, res?.error || "Gate update failed.", "danger");
      return;
    }
    setMessage(gateMsg, `Gate ${decision}.`, decision === "approved" ? "success" : "danger");
    await loadState();
  } catch (err) {
    setMessage(gateMsg, `Gate update failed: ${err?.message || err}`, "danger");
  }
}

async function handleRunCicdSample() {
  const status = byId("status");
  setMessage(status, "Running Semgrep, Trivy, OWASP ZAP, and Nuclei security gate...");
  try {
    const res = await invoke(RESOLVER_KEYS.runCicdGate, {
      provider: "gitlab",
      repoRef: "autonomouscereal/agentic-ops-forge",
      branch: "main",
      targetUrl: "https://staging.example.invalid",
      requireChange: true,
      tools: {
        semgrep: { status: "passed", critical: 0, high: 0, medium: 1, low: 0 },
        trivy: {
          critical: 1,
          high: 0,
          medium: 1,
          low: 0,
          topCve: "CVE-2026-1234",
          cvssScore: 9.1,
          inKev: true,
          internetExposed: true,
        },
        owasp_zap: { exitCode: 2, critical: 0, high: 0, medium: 2, low: 1 },
        nuclei: { status: "passed", critical: 0, high: 0, medium: 0, low: 0 },
      },
    });
    if (!res?.ok) {
      setMessage(status, res?.error || "CI/CD gate evaluation failed.", "danger");
      return;
    }
    await loadState();
  } catch (err) {
    setMessage(status, `CI/CD gate evaluation failed: ${err?.message || err}`, "danger");
  }
}

async function start() {
  try {
    // Apply the host's light or dark theme tokens before the first render.
    await view.theme.enable();
  } catch {
    // Hosts without theming keep the CSS fallback colors.
  }
  byId("refresh").addEventListener("click", loadState);
  byId("run-cicd-sample").addEventListener("click", handleRunCicdSample);
  byId("approve-gate").addEventListener("click", () => handleGateDecision("approved"));
  byId("reject-gate").addEventListener("click", () => handleGateDecision("rejected"));
  byId("postmortem-form").addEventListener("submit", draftPostmortem);
  await loadState();
}

start();
