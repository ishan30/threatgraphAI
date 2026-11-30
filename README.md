# ThreatGraph AI

An investigation workbench for SOC analysts. Search an IP, domain, file hash, host or alert ID, and it shows the related entities as a graph, scores them with transparent rules, traces a **potential** attack path, and asks Claude to explain the evidence.

Built for a 3-hour build day. It uses **synthetic data only**: no real SIEM, threat feed or customer telemetry is connected.

## Prerequisites

- Node.js 24 (`nvm install 24 && nvm use 24`; the repo includes `.nvmrc`)
- An Anthropic API key, for live AI explanations (optional; without it the app shows a labelled offline sample)

## Setup

```bash
cd backend && npm install && cp .env.example .env   # then add ANTHROPIC_API_KEY to .env
cd ../frontend && npm install
```

`backend/.env` keys:

| Key | Purpose |
|---|---|
| `ANTHROPIC_API_KEY` | Your key. Stays on the backend and is never sent to the browser. |
| `CLAUDE_MODEL` | `claude-haiku-5-5` for development; `claude-sonnet-5-5` or `claude-opus-5-5` for the demo. |
| `CLAUDE_EFFORT` | `low`, `medium` (default) or `high`. |
| `PORT` | Backend port, default 3000. |

## Run

Two terminals:

```bash
cd backend && npm run dev     # API on http://localhost:3000
cd frontend && npm start      # app on http://localhost:4200 (proxies /api to the backend)
```

Check the engine without starting a server: `cd backend && npm run check`.

## Demo script (2-3 minutes)

1. Open http://localhost:4200. The graph around `185.220.101.45` loads.
2. Click **FINANCE-LAPTOP-01**. The header shows a Critical score of 90, with the rule breakdown, alerts and evidence.
3. Click **Explore attack path**. Fifteen steps light up, each with evidence, time and why it matters. The MITRE ATT&CK tactic chain (Resource Development → Initial Access → Execution → Defense Evasion → Command and Control) sits above the steps, and 14 of the 15 steps carry technique tags such as `T1059.001` that link to attack.mitre.org.
4. Click **Investigate with AI**. The result shows the summary, narrative with evidence IDs, suspicious relationships, next steps and limitations.
5. Pick "Benign: dev workstation false positive" from the scenario menu. There is no attack path, and the activity is routine.

## How it works

- **Data:** `backend/src/data/threat-fixtures.ts`, 22 entities, 27 relationships and 24 events.
- **Risk engine:** `backend/src/services/risk.service.ts`. Deterministic rules. Claude never changes a score.
- **Attack path:** the suspicious relationships in the connected component, in time order.
- **MITRE ATT&CK:** `backend/src/data/mitre-attack.ts` maps suspicious relationships to ATT&CK techniques. It is an analyst-curated interpretation, kept apart from the evidence; a step is left unmapped when its event does not show a technique.
- **AI:** `backend/src/services/investigation.service.ts`. Claude receives an evidence pack and returns structured JSON. The backend drops any evidence ID or link that is not in the dataset, and it stamps the engine's score onto the result.
- **Frontend:** Angular standalone components with signals. One store (`core/state/investigation.store.ts`) holds all UI state. Cytoscape draws the graph.

## Limits

This is a functional prototype, not a production threat-intelligence platform. The attack path is a potential sequence for analyst review, not a confirmed attack.
