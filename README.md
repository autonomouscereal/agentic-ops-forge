# Agentic Ops Forge (Atlassian Codegeist 2026)

Governance, CI/CD security triage, RACI intake, and approval-gate workflows built on **Atlassian Forge** (`nodejs24.x`), **Rovo Agent** (`rovo:agent`), and **Atlassian MCP** (`rovo:mcp`).

Adapted from Cyril Blyseth's **Agentic-IT** control plane architecture for Atlassian Codegeist 2026 (*"Build with context. Ship with confidence."*).

## Codegeist 2026 Track Alignment
- **Primary Track:** Apps for Software Teams
- **Bonus Tracks:** Best Rovo Agents (`rovo:agent`), Best Atlassian MCP App (`rovo:mcp`)

## Modules (6 `rovo:agent` + `rovo:mcp` Actions)
- `evaluate-cicd-gate`: Normalizes Semgrep, Trivy, OWASP ZAP (exit code `2` mapped to findings, not scanner error), and Nuclei runs, auto-triages KEV/exposure risk, and opens `Platform-Change-Board` gates.
- `triage-security-finding`: Prioritizes SAST/SCA/DAST/CVE/KEV findings with SLA and RACI ownership.
- `route-service-intake`: Classifies requests into Incident / Request / Change while blocking leaked tokens.
- `create-approval-gate`: Fail-closed approval gate for high-risk actions (`prod_deploy`, `iam_grant`, `firewall_rule`).
- `resolve-approval-gate`: Records operator `approved` / `rejected` decisions with fail-closed secret inspection.
- `draft-postmortem-evidence`: Generates structured postmortem evidence markdown from incident records.

## Interactive Workbench (GitHub Pages)
Live browser workbench executing the bundled Forge handlers (`src/index.js`) and Custom UI view logic (`panel-model.js`):
- `https://autonomouscereal.github.io/agentic-ops-forge/`

## Jira Issue Panel (Custom UI)
The `agentic-ops-issue-panel` module is a Forge Custom UI view. For the open issue it shows:
- the stored security triage result (priority, risk score, SLA, KEV/exposure, RACI owner),
- the normalized 4-scanner CI/CD gate summary + **Run CI/CD gate** button,
- the service-intake route computed from the issue's own summary and description,
- the approval-gate status + inline operator **Approve / Reject** controls when pending,
- a **Draft postmortem evidence** form that calls `draftPostmortemEvidence` and renders its markdown.

| Path | Role |
|---|---|
| `src/resolver.js` | `@forge/resolver` backend (`issuePanelResolver` -> `resolver.handler`) with `getPanelState`, `draftPostmortem`, `decideGate`, and `runCicdGate`. The issue key always comes from the Forge invocation context, never from the browser payload. |
| `static/issue-panel/index.html`, `panel.css` | Static page. No inline scripts or styles, so the default Custom UI CSP needs no `permissions.content` opt-in. |
| `static/issue-panel/src/main.js` | DOM code; calls the resolver with `@forge/bridge` `invoke` and writes all values with `textContent`. |
| `static/issue-panel/src/panel-model.js` | Pure view logic (section summaries, markdown blocks, form checks), unit tested in Node. |
| `scripts/build-ui.mjs` | esbuild bundle into `static/issue-panel/build` (resource `main`) and `docs/demo-bundle.js`. |

## Local Test
```bash
npm install
npm test        # handlers, resolver, view logic, UI build, and Forge's own manifest validator (@forge/manifest)
npm run build   # writes static/issue-panel/build for forge deploy / forge tunnel
```

## Deploy to Atlassian Forge (Requires Atlassian Account + Dev Site)
1. `npm install -g @forge/cli`
2. `forge login`
3. `forge register` (updates `app.id` in `manifest.yml`)
4. `npm install && npm run build`, then `forge deploy` and `forge install`
5. Record <=3 min walkthrough and submit at `https://codegeist2026.devpost.com/` before Dec 22, 2026 (12:00 PM PT).
