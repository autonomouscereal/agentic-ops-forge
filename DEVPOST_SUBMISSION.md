# Agentic Ops Governance — Atlassian Codegeist 2026 Devpost Submission Packet

## Project Name
**Agentic Ops Governance** (`Rovo Agent` + `rovo:mcp` Server + `Jira Custom UI Issue Panel`)

## Tagline (Elevator Pitch)
Fail-closed DevSecOps triage, Semgrep/Trivy/OWASP ZAP/Nuclei CI/CD security gates, ITIL/RACI intake routing, and human-in-the-loop approval gates directly inside Atlassian Jira, JSM, and Rovo.

## Target Category
- **Apps for Software Teams** (`$120,000` prize pool — closes December 22, 2026 at 12:00 PM PT)

## Links & Media (Check Video Host Policy Before Devpost Paste!)
- **GitHub Repository:** `https://github.com/autonomouscereal/agentic-ops-forge`
- **Live Interactive Workbench (Zero Install Required):** `https://autonomouscereal.github.io/agentic-ops-forge/`
- **Video Walkthrough Player (Non-YouTube HTML5 MP4 + English WebVTT Captions, `< 3 min`):** `https://autonomouscereal.github.io/agentic-ops-forge/video.html`
- **Direct MP4 Download:** `https://autonomouscereal.github.io/agentic-ops-forge/demo_walkthrough.mp4`
- **PDF Presentation Deck (7 Slides):** `presentation/Codegeist_Agentic_Ops_Forge.pdf`
- **Privacy / Terms Policy:** `PRIVACY.md` in repository root

> **Policy Note for Cyril Before Submitting on Devpost:** Devpost's default video field typically validates **YouTube or Vimeo** embed URLs. If Devpost rejects the direct GitHub Pages video URL (`video.html`) and you want zero YouTube uploads, upload `docs/demo_walkthrough.mp4` cleanly to **Vimeo** and paste the Vimeo URL into Devpost's video field, while keeping the direct interactive workbench link (`https://autonomouscereal.github.io/agentic-ops-forge/`) as the live app demo URL.

---

## Devpost Markdown Narrative

### Inspiration
Modern engineering teams connect Rovo Agents and external coding agents to Jira and CI/CD pipelines, yet standard automation lacks deterministic guardrails. Scanners dump raw findings without exploitability weighting (often misclassifying OWASP ZAP exit code `2` as a scanner failure), users accidentally paste API tokens into Jira tickets or gate comments, and custom UI payloads can spoof client-supplied `issueKey` context unless bound fail-closed at the Forge resolver layer.

### What It Does
**Agentic Ops Governance** brings production patterns from the open-source `Agentic-IT` enterprise SOC/ITSM platform natively into Atlassian **Forge (`nodejs24.x`)**, **`rovo:agent`**, **`rovo:mcp`**, and **`jira:issuePanel`**:
1. **`triage-security-finding` & `evaluate-cicd-gate`:** Normalizes multi-scanner CI/CD results across Semgrep, Trivy, OWASP ZAP, and Nuclei (treating ZAP exit code `2` accurately as findings rather than tool crashes), prioritizes CISA KEV + internet-exposed vulnerabilities (`Critical / 4h SLA` -> `SOC-Incident-Response`), and automatically creates `pending_approval` release gates on `Platform-Change-Board`.
2. **`route-service-intake`:** Flattens Jira REST v3 Atlassian Document Format (ADF) payloads and classifies tickets deterministically into Incidents (`SOC-Tier1` / `NOC-Operations`), Changes (`IAM-Governance` / `Platform-Change-Board`), or Requests (`Service-Desk`) with explicit RACI ownership.
3. **`create-approval-gate` & `resolve-approval-gate`:** Requires explicit human operator sign-off with written justification and UTC timestamps inside the Jira sidebar or Rovo chat before elevated actions (`iam_grant`, `prod_deploy`, `firewall_rule`, `quarantine_host`, `secret_rotate`) advance.
4. **Fail-Closed Secret Guard & `draft-postmortem`:** Scans incoming intake text, gate comments, and postmortem requests for raw GitHub/Slack/AWS tokens, PEM keys, JWTs, and password strings, returning `blocked: true` before anything is persisted to Forge App Storage (`triage:`, `cicd:`, `gate:`, `postmortem:` keys) or echoed by Rovo.
5. **Trusted Forge Context Enforcement:** `src/resolver.js` resolves `issueKey` strictly from Forge invocation context rather than trusting browser custom-UI arguments.

### How We Built It
- **Forge Manifest (`manifest.yml`):** Combines `jira:issuePanel`, `rovo:agent`, `rovo:mcp`, and `function` handlers (`6` actions / `7` functions) under `nodejs24.x` (`ari:cloud:ecosystem::app/13e38ca0-6151-4599-ae62-ee08ff5af063`), deployed cleanly to live Jira Cloud (`cyrilblyseth.atlassian.net` v2.0.0).
- **CSP-Compliant Custom UI:** Built with `esbuild` into `static/issue-panel/build/` (`index.html`, `panel.css`, `panel.js`) using Atlassian design tokens with zero inline `<script>` tags and zero `innerHTML` injection.
- **Dual-Mode Interactive Workbench (`docs/index.html`):** Bundles the exact core handler module (`src/index.js` -> `docs/demo-bundle.js`) so judges can test live multi-scanner gating, secret blocking, approval transitions, and postmortem drafting immediately in the browser without configuring a Jira tenant.

### Challenges We Ran Into
- Keeping identical deterministic behavior and security invariants across `rovo:mcp` external agent calls, conversational `rovo:agent` invocations, and browser `jira:issuePanel` calls without duplicating business rules or weakening `issueKey` isolation.
- Guaranteeing strict Atlassian CSP compliance (`no inline scripts`, `no innerHTML`) across dynamic evidence tables and approval state transitions.

### Accomplishments We're Proud Of
- **26 / 26 Automated Tests Passing** across `tests/forge-handlers.test.js` (`8`), `tests/panel-resolver.test.js` (`9`), `tests/panel-model.test.js` (`8`), and `tests/panel-build.test.js` (`1`) with 0 failures and 0 skipped.
- **Full `@forge/manifest` Validation Pass** with built Custom UI assets.
- **Live Jira Cloud `SEC-1` Verification:** Deployed and captured inside a live Jira Cloud site (`presentation/jira-live-cicd-panel.jpg`, `presentation/jira-live-approval-pending.jpg`, `presentation/jira-live-gate-approved.jpg`).

### What We Learned
Sharing one pure handler kernel across Forge `rovo:mcp`, `rovo:agent`, and Custom UI resolvers makes security testing straightforward and ensures external AI agents cannot bypass human RACI gates.

### What's Next
Expanding connector templates for live GitLab Runner webhook ingestion directly into Jira Cloud App Events and exporting signed audit bundles for SOC/change-advisory compliance.

### Built With
`atlassian-forge` `rovo` `mcp` `jira-cloud` `nodejs` `javascript` `esbuild` `devsecops` `semgrep` `trivy` `owasp-zap` `nuclei`

---

## Judge Testing Instructions (Step-by-Step)
1. **No-Setup Browser Test (Recommended First Check):**
   - Open `https://autonomouscereal.github.io/agentic-ops-forge/`.
   - Trigger the default **CI/CD Gate + KEV** scenario to inspect Trivy + OWASP ZAP exit code `2` normalization and automatic `pending_approval` creation.
   - Click **Test Secret Leak Guard** (`#preset-secret`) to observe fail-closed rejection (`blocked: true`) when an exposed token appears in ticket text.
   - Switch back, click **Approve Gate**, and click **Draft Postmortem** to inspect stateful transition persistence.
2. **Local CLI Verification:**
   ```bash
   git clone https://github.com/autonomouscereal/agentic-ops-forge
   cd agentic-ops-forge
   npm install && npm run build && npm test
   ```
   Expected result: `esbuild` bundles cleanly and all `26 / 26` tests pass via `node --test`.
