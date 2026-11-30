# ThreatGraph AI — Implementation Plan

From disconnected security signals to an explainable attack story. A local, synthetic-data MVP built in 3 hours.

The clickable reference is `prototype/index.html`, and it is published here: https://claude.ai/artifact/QKApx44VqTHGcrYyddN1Dk. The production build must look and behave like it, with a real backend and a live Claude call in place of the prototype's in-page logic and simulated AI.

---

## 1. Decisions already made

| Topic | Decision |
|---|---|
| Runtime | Node 24 (`.nvmrc`), Angular 22 standalone components + Signals, Express + TypeScript |
| Data | In-memory TypeScript fixtures ported from the prototype: 22 entities, 27 relationships, 24 events |
| Risk | Indicator flags in fixtures; backend rules compute scores (section 5). Claude never scores |
| Attack path | Connected component of suspicious relationships, ordered by timestamp (section 6) |
| Graph scope | Search shows the 2-hop neighbourhood of the searched entity; a toggle shows everything connected to the focus ("All connected") |
| AI | Claude gets an evidence pack of IDs and facts and returns structured JSON. The backend validates it and drops unknown IDs. If the call fails, the backend returns a labelled canned fallback |
| Model | `CLAUDE_MODEL` env var. `claude-haiku-5-5` while building; `claude-sonnet-5-5` or `claude-opus-5-5` for the demo |
| Look | CRED-style neo-pop: pure black, white type, Manrope + JetBrains Mono, sharp corners, raised 3D buttons, one violet accent (`#8f6bff`) for AI and the attack path |
| Styling | One global `styles.scss` copied from the prototype; components reuse its class names. No UI library |
| Graph | Cytoscape.js + `cytoscape-fcose` layout |

## 2. Folder layout

```text
.
├── .nvmrc                      # 24
├── CLAUDE.md                   # rules for every coding session
├── docs/IMPLEMENTATION_PLAN.md # this file
├── prompts/                    # one prompt per phase
├── prototype/index.html        # reference implementation
├── backend/
│   ├── package.json  tsconfig.json  .env.example  .env (never committed)
│   └── src/
│       ├── server.ts                    # express app, cors, json, routes, error handler
│       ├── models/graph.types.ts        # shared contract (copied to frontend)
│       ├── data/threat-fixtures.ts      # ENTITIES, RELATIONSHIPS, EVENTS
│       ├── services/graph.service.ts    # adjacency, neighbourhood, graph response, attack path
│       ├── services/risk.service.ts     # deterministic scoring
│       ├── services/entity.service.ts   # search, entity detail
│       ├── services/investigation.service.ts  # evidence pack, validation, fallback
│       ├── ai/claude.service.ts         # Anthropic SDK call
│       ├── ai/prompts.ts                # system prompt + user prompt builder
│       ├── ai/fallback.ts               # canned investigations
│       ├── routes/api.routes.ts         # all /api routes
│       └── scripts/check-engine.ts      # prints scores + path for acceptance checks
└── frontend/
    ├── proxy.conf.json                  # /api -> http://localhost:3000
    └── src/
        ├── styles.scss                  # ported from prototype <style>
        └── app/
            ├── app.ts / app.html / app.config.ts
            ├── core/models/graph.types.ts       # identical copy of backend contract
            ├── core/services/api.service.ts     # HttpClient wrappers
            ├── core/state/investigation.store.ts# signals: focus, selection, scope, filters, path, ai, flow
            ├── core/ui/icons.ts                 # SVG icon strings per entity type
            └── features/
                ├── top-bar/          # brand, search, scenario select, demo stepper, status
                ├── threat-graph/     # toolbar (scope + filters), cytoscape canvas, legend, controls, tooltip
                ├── side-panel/       # header + tabs: details-tab, path-tab, ai-tab
                └── timeline/         # bottom event strip
```

## 3. Shared contract — `graph.types.ts`

Backend and frontend use **identical copies** of this file. Never change one without the other.

```ts
export type EntityType = 'ip' | 'domain' | 'endpoint' | 'hash' | 'process' | 'alert';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type RelationshipType =
  | 'COMMUNICATES_WITH' | 'RESOLVES_TO' | 'CONNECTS_TO' | 'EXECUTES_ON'
  | 'CREATES_FILE' | 'ASSOCIATED_WITH' | 'TRIGGERED_ALERT';

export interface Indicators { suspIp?: boolean; suspDomain?: boolean; encodedPs?: boolean; suspHash?: boolean; }

export interface Entity {
  id: string; type: EntityType; label: string; description: string;
  firstSeen: string; lastSeen: string;          // ISO 8601 UTC
  indicators: Indicators;
  severity?: 'low' | 'medium' | 'high';         // alerts only
  fields: Record<string, string>;               // display facts: SHA256, PID, Owner...
  evidenceIds: string[];                        // event ids touching this entity
}

export interface Relationship {
  id: string; source: string; target: string; type: RelationshipType;
  timestamp: string; evidenceId: string; description: string;
  suspicious: boolean; why?: string;            // why: "why it matters" text, suspicious edges only
}

export interface SecurityEvent {
  id: string; timestamp: string; type: string;
  sourceId: string; targetId?: string; description: string;
  fields: Record<string, string | number>;
}

export interface RiskHit { points: number; rule: string; viaEntityId: string; hops: number; }
export interface RiskAssessment { score: number; level: RiskLevel; hits: RiskHit[]; }
export interface ScoredEntity extends Entity { risk: RiskAssessment; }

export interface GraphNodeData { id: string; label: string; type: EntityType; riskScore: number; riskLevel: RiskLevel; }
export interface GraphEdgeData { id: string; source: string; target: string; type: RelationshipType; label: string; suspicious: boolean; }
export interface GraphResponse {
  focusId: string; scope: '2hop' | 'full';
  nodes: { data: GraphNodeData }[]; edges: { data: GraphEdgeData }[];
  events: SecurityEvent[];                      // events whose source and target are both in the graph
}

export interface EntityRelationshipView { relationship: Relationship; otherId: string; direction: 'out' | 'in'; }
export interface EntityDetailResponse {
  entity: ScoredEntity;
  relationships: EntityRelationshipView[];      // suspicious first, then by time
  alerts: ScoredEntity[];                       // directly linked alert entities
  events: SecurityEvent[];                      // events of its relationships, by time
}

export interface AttackPathStep {
  order: number; relationship: Relationship;
  source: GraphNodeData; target: GraphNodeData;
  event: SecurityEvent; why: string;
}
export interface AttackPathResponse { entityId: string; found: boolean; sequence: GraphNodeData[]; steps: AttackPathStep[]; }

export interface NarrativeItem { text: string; evidenceIds: string[]; }
export interface SuspiciousRelationshipFinding { source: string; target: string; reason: string; evidenceIds: string[]; }
export interface InvestigationResponse {
  entityId: string;
  summary: string;
  riskScore: number; riskLevel: RiskLevel;      // always copied from the risk engine
  confidence: 'low' | 'medium' | 'high';
  attackNarrative: NarrativeItem[];
  suspiciousRelationships: SuspiciousRelationshipFinding[];
  recommendedActions: string[];
  limitations: string[];
  meta: {
    source: 'live' | 'fallback'; model: string; fallbackReason?: string;
    evidenceCheck: { cited: number; valid: number }; droppedIds: string[];
  };
}

export interface ApiError { error: string; message: string; }
```

## 4. REST API (backend, port 3000)

| Method | Path | Returns | Notes |
|---|---|---|---|
| GET | `/api/health` | `{ status: 'ok', model, aiConfigured: boolean }` | `aiConfigured` is true when a key is set; never return the key |
| GET | `/api/demo` | `{ defaultFocusId: 'ip-001', scenarios: [{id:'ip-001',label:'Finance laptop intrusion · 185.220.101.45'},{id:'ep-003',label:'Benign: dev workstation false positive'}] }` | |
| GET | `/api/search?q=` | `GraphNodeData[]` (max 10) | Case-insensitive: exact label or id first, then label contains, then any `fields` value contains. `q` is required and at most 200 chars, else 400 |
| GET | `/api/entity/:id` | `EntityDetailResponse` | 404 `ApiError` if unknown |
| GET | `/api/graph/:entityId?scope=2hop\|full` | `GraphResponse` | Default scope `2hop`: every entity within 2 hops over **all** relationships. Edges included only if both ends are included |
| GET | `/api/attack-path/:entityId` | `AttackPathResponse` | `found:false` with empty arrays when there is no path |
| POST | `/api/investigate` | `InvestigationResponse` | Body `{ entityId: string }`, validated with zod. Always 200 with `meta.source` = `live` or `fallback`, unless entityId is invalid (400/404) |
| POST | `/api/expand` | `GraphResponse` | Body `{ entityId }`. 1-hop neighbourhood. Optional, not used in the demo |

All errors return `{ error, message }` with a 4xx/5xx status. One express error-handling middleware, so nothing leaks stack traces.

## 5. Risk engine (deterministic) — port from the prototype

The prototype's `RULES`, `near()` and per-node loop are the reference.

- `near(id, depth, onlySuspicious)` is a breadth-first search over relationships in both directions. It returns `{ entityId: hops }`, with the start node at 0.
- For each entity, take `near(entity, 2, true)`, sorted by hops. For each rule below, find the **closest** entity that has the indicator:

| Rule | Indicator | Points at 0–1 hop | Points at 2 hops |
|---|---|---:|---:|
| Known suspicious IP in dataset | `suspIp` | 25 | 12 |
| Suspicious domain association | `suspDomain` | 20 | 10 |
| Encoded PowerShell execution | `encodedPs` | 25 | 12 |
| Suspicious file hash association | `suspHash` | 20 | 10 |
| Related security alert | an alert entity with severity `high` or `medium`, either directly linked by any relationship or within 2 suspicious hops (not the entity itself) | 10 | 10 |

- The 2-hop value is `Math.floor(points / 2)`.
- Score = the sum, capped at 100. Level: 0–29 low, 30–59 medium, 60–79 high, 80–100 critical.
- Record every hit as `{ points, rule, viaEntityId, hops }`, so the UI can show "Why this score".
- Scores are computed once at startup and cached.

**Expected output** (acceptance check for phase 2):

```
185.220.101.45 67 high      45.133.1.20 55 medium      10.20.4.17 0 low
8.8.8.8 0 low               20.190.151.7 0 low         msft-update-cdn.example 67 high
invoice-portal.example 67 high   login.microsoftonline.com 0 low   accounts.google.com 0 low
FINANCE-LAPTOP-01 90 critical    HR-LAPTOP-02 0 low     DEV-WS-03 0 low
9f2c1d…e41a 45 medium       b71e0a…09cc 20 low         4a8d22…7f30 0 low
outlook.exe 35 medium       powershell.exe 77 high     rundll32.exe 64 high
chrome.exe 0 low            ALERT-2026-001 44 medium   ALERT-2026-002 57 medium
ALERT-2026-003 0 low        totals: critical 1, high 5, medium 5, low 11
```

## 6. Attack path — port from the prototype's `attackPath()`

1. Take `near(entityId, 99, true)`. If it holds fewer than 2 entities, return `found:false`.
2. Steps are all suspicious relationships whose source is in that component, sorted by `timestamp` ascending. Break ties by relationship id.
3. `sequence` lists the unique entities in the order they first appear across the steps (source before target).
4. Each step carries its relationship, both endpoint node data, the event matching its `evidenceId`, and its `why` text.

Expected: `ep-001` (or any entity on the chain) gives **15 steps**, starting with the passive-DNS observation from 26 Nov. `ep-003`, `ep-002` and `ip-004` give `found:false`.

## 7. AI investigation

**Flow:** validate the request → build the evidence pack → call Claude (if a key is set) → parse and validate → enforce the rules → return. If any step fails, return the fallback.

**Evidence pack** (built in `investigation.service.ts`, plain JSON in the user message):
- `focus`: id, type, label, description, risk `{score, level, hits}`.
- `entities`: everything within 2 hops (all relationships). For each: id, type, label, description, risk score and level, indicators.
- `relationships`: every relationship among those entities: id, source, target, type, timestamp, suspicious, evidenceId.
- `events`: the events referenced by those relationships: id, timestamp, type, description.
- `attackPath`: ordered relationship ids, or an empty array.

**Claude call** (`claude.service.ts`):
- `new Anthropic()` reads `ANTHROPIC_API_KEY` from the environment.
- `client.messages.create({...}, { timeout: 45_000, maxRetries: 1 })` with `model: process.env.CLAUDE_MODEL ?? 'claude-haiku-5-5'` and `max_tokens: 8000`.
- `output_config: { effort: process.env.CLAUDE_EFFORT ?? 'medium', format: { type: 'json_schema', schema: <JSON schema of the AI output> } }`.
- Do **not** send `temperature`, `thinking`, `budget_tokens` or an assistant prefill. Current models reject them.
- Check `stop_reason`: `refusal` or `max_tokens` counts as a failure, so return the fallback. Otherwise take the first `text` block, `JSON.parse` it, and validate it with zod.
- Errors: catch with `instanceof Anthropic.APIError` and subclasses, never by string matching. Log the status and class name only.

**AI output schema** (what Claude returns; the backend adds `entityId`, `riskScore`, `riskLevel` and `meta`):
`{ summary: string, confidence: 'low'|'medium'|'high', attackNarrative: {text, evidenceIds[]}[], suspiciousRelationships: {source, target, reason, evidenceIds[]}[], recommendedActions: string[], limitations: string[] }`. Every object has `additionalProperties: false`, and every property is required.

**Enforcement after parsing** (this is what makes "Claude never invents evidence" true in code):
- Remove every `evidenceIds` entry that is not an event id in the pack, and add it to `meta.droppedIds`.
- Drop narrative items that have no valid evidence left.
- Drop a suspicious-relationship finding unless both ends are pack entities, a relationship exists between them in either direction, and it keeps at least one valid evidence id.
- Overwrite `riskScore` and `riskLevel` with the engine's values.
- `meta.evidenceCheck = { cited, valid }`, counted before and after filtering.

**Fallback** (`ai/fallback.ts`): if the focus entity is on an attack path, return the prototype's `CANNED` investigation. Otherwise build the prototype's `benign(n)` output from the data. Set `meta.source='fallback'` and `fallbackReason` (`no_api_key`, `timeout`, `api_error`, `refusal`, `invalid_output`). The UI must say "Offline sample, not live AI" when `source` is `fallback`.

## 8. Frontend behaviour (port from the prototype)

- **State** lives in one signals store: `focusId`, `selectedId`, `scope`, `hiddenTypes`, `hiddenLevels`, `path` (AttackPathResponse or null), `showAllLabels`, `tab`, an `ai` map of entityId → `{status:'idle'|'loading'|'done'|'error', stage, result}`, and `flow` `{search, select, path, ai}`.
- **Top bar:** brand, a search form (`/` focuses it), the scenario select fed by `/api/demo`, the 4-step demo tracker, a status pill and a "Synthetic data" badge.
- **Graph toolbar:** "Around [focus]" + a 2 hops / Full dataset control + a count shown, then type chips and risk chips. Chips with a count of 0 are disabled.
- **Graph:** the prototype's cytoscape style block, unchanged (risk-tinted nodes, size mapped to score, glow on high/critical, red suspicious edges, dashed routine edges, a violet dashed attack path with a moving dash offset, label pills, smart edge labels), plus the tooltip, legend, zoom/fit controls, the "Highlight attack path" primary button and the "Show all edge labels" toggle.
- **Side panel:** a fixed header (type, name, score, level, Explore attack path, Investigate with AI) above the tabs Entity details / Attack path / AI investigation.
- **Timeline:** the bottom strip of events in the current graph. Events unrelated to the selection or path fade out, and clicking one pulses its edge.
- **Loading and empty states:** match the prototype (graph overlay spinner, no-match overlay, no-path empty state, AI stage list).
- **AI stages** are cosmetic. Advance them every 600 ms while the HTTP call runs; show the result when the call returns.

## 9. Phases, time boxes and prompts

| # | Prompt file | Time | Milestone |
|---|---|---|---|
| 1 | `prompts/01-setup.md` | 10 min | Both apps start; `/api/health` answers through the proxy |
| 2 | `prompts/02-backend-data-and-engines.md` | 25 min | `npm run check` prints the expected scores and the 15-step path |
| 3 | `prompts/03-backend-api.md` | 15 min | All GET endpoints pass curl checks |
| 4 | `prompts/04-claude-investigation.md` | 25 min | `/api/investigate` returns validated JSON, live and fallback |
| 5 | `prompts/05-frontend-shell-and-theme.md` | 20 min | Black neo-pop shell with top bar, panels, timeline and the store |
| 6 | `prompts/06-threat-graph.md` | 25 min | Interactive graph matches the prototype |
| 7 | `prompts/07-side-panel-details.md` | 15 min | Header + Entity details tab |
| 8 | `prompts/08-attack-path-ai-timeline.md` | 30 min | Attack path, AI tab, timeline |
| 9 | `prompts/09-polish-and-demo.md` | 15 min | Full demo script passes twice in a row |

Buffer: about 10 min. If you are behind schedule, cut in this order: `/api/expand`, the risk chips, the keyboard shortcuts, the tooltip, the timeline dimming.

## 10. Demo script (the acceptance test for the whole build)

1. Open http://localhost:4200. The graph around `185.220.101.45` loads, and the tracker shows Search ✓.
2. Click `FINANCE-LAPTOP-01`. The header shows 90 Critical and Details lists the risk breakdown, alerts, relationships and evidence.
3. Click **Explore attack path**. 15 steps light up in order on the graph and in the panel, each with evidence, time and why it matters. The ATT&CK tactic chain shows above the steps, and every step except r11 shows its technique tags.
4. Click **Investigate with AI**. The stages run, then the summary, narrative with evidence chips, suspicious relationships, next steps, limitations and the evidence check appear. The model name is visible.
5. Choose the "Benign: dev workstation" scenario. There is no attack path, everything is Low, and the AI says the activity looks routine.

## 11. Additions after the MVP

- **MITRE mapping:** `backend/src/data/mitre-attack.ts` maps suspicious relationships to ATT&CK (T…) and ATLAS (AML.T…) techniques. `AttackPathStep.mitre: MitreTechnique[]`. Analyst-curated, kept apart from the evidence; unmapped when the event does not show a technique.
- **Agent swarm scenario:** `backend/src/data/agent-swarm-fixtures.ts` (17 entities, 13 relationships, 13 events), appended to the dataset by `threat-fixtures.ts`. New entity types `agent | tool | credential | document`; new relationship types `READS | DELEGATES_TO | USES_CREDENTIAL | CALLS_TOOL | SPAWNS`; new optional fields `Entity.allowedTools`, `Entity.issuedTo`, `Indicators.promptInjection`.
- **Swarm classifier:** `backend/src/services/swarm.service.ts`. Deterministic rules over the suspicious component: prompt-injection propagation (agent reads flagged content, then delegates), credential misuse (credential used by an agent other than `issuedTo`), tool outside allowlist (`allowedTools`), runaway fan-out (`Tasks spawned` ≥ 20 in one SPAWNS event), exfiltration (agent tool sends to a `suspDomain`). Returned as `AttackPathResponse.swarm` and included in the AI evidence pack; Claude explains it but never sets it.
- **Risk:** new rule `promptInjection` (25) and +20 per swarm category the entity takes part in directly.
- **Graph scope `full`:** everything connected to the focus, so separate scenarios do not mix.
- **Demo scenarios:** `agent-002` (agent swarm) and `agent-005` (benign calendar agent).

