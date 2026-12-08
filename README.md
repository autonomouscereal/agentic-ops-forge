# Agentic Ops Forge (Atlassian Codegeist 2026)

Governance, CI/CD security triage, RACI intake, and approval-gate workflows built on **Atlassian Forge** (`nodejs24.x`), **Rovo Agent** (`rovo:agent`), and **Atlassian MCP** (`rovo:mcp`).

Adapted from Cyril Blyseth's **Agentic-IT** control plane architecture for Atlassian Codegeist 2026 (*"Build with context. Ship with confidence."*).

## Codegeist 2026 Track Alignment
- **Primary Track:** Apps for Software Teams
- **Bonus Tracks:** Best Rovo Agents (`rovo:agent`), Best Atlassian MCP App (`rovo:mcp`)

## Modules
- `triage-security-finding`: Prioritizes SAST/SCA/DAST/CVE/KEV findings with SLA and RACI ownership.
- `route-service-intake`: Classifies requests into Incident / Request / Change while blocking leaked tokens.
- `create-approval-gate`: Fail-closed approval gate for high-risk actions (`prod_deploy`, `iam_grant`, `firewall_rule`).
- `draft-postmortem-evidence`: Generates structured postmortem evidence markdown from incident records.

## Local Test
```bash
npm test
```

## Deploy to Atlassian Forge (Requires Atlassian Account + Dev Site)
1. `npm install -g @forge/cli`
2. `forge login`
3. `forge register` (updates `app.id` in `manifest.yml`)
4. `forge deploy` and `forge install`
5. Record <=3 min walkthrough and submit at `https://codegeist2026.devpost.com/` before Dec 22, 2026 (12:00 PM PT).
