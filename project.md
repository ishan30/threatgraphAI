# ThreatGraph AI — Build Day Project Specification

## 1. Project Overview

**Project Name:** ThreatGraph AI  
**Tagline:** From disconnected security signals to an explainable attack story.

**Objective:** Build an AI-powered cybersecurity threat investigation workbench that helps security analysts discover relationships between suspicious entities, visualize potential attack paths, understand security evidence, and generate investigation insights using Claude.

The application should transform disconnected security indicators into an interactive threat graph and an explainable investigation narrative.

### Event constraints

- Total implementation time: **3 hours**.
- Frontend: Angular.
- Backend: Node.js + Express + TypeScript.
- AI: Anthropic Claude API.
- No access to Google Chronicle, Google SecOps, Splunk, or production SIEM infrastructure.
- No proprietary customer data or production telemetry.
- The complete demonstration must work using synthetic threat intelligence data.
- The application must run locally.

This is a functional MVP, not a production-ready threat intelligence platform.

---

## 2. Product Vision

ThreatGraph AI should simulate how a SOC analyst investigates a suspicious security alert.

An analyst searches for an IP address, domain, file hash, hostname, or alert ID.

The application:

1. Identifies the searched entity.
2. Retrieves its related entities and security events.
3. Constructs an interactive relationship graph.
4. Highlights suspicious connections and potential attack paths.
5. Calculates deterministic risk scores.
6. Uses Claude to explain the evidence and generate an investigation narrative.
7. Recommends the next investigative steps.

The main differentiator is not simply displaying a graph. It is explaining **why entities are connected, what the relationships mean, and which evidence supports an investigation hypothesis.**

---

## 3. Core Features — MVP Scope

### Feature 1: Threat Entity Search

Provide a prominent search bar supporting:

- IP addresses
- Domains
- File hashes
- Hostnames
- Alert IDs

Include a predefined demo scenario so the application can be demonstrated without manually entering data.

### Feature 2: Interactive Threat Graph

Use Cytoscape.js to visualize relationships between entities.

Supported node types:

| Entity | Example |
|---|---|
| IP Address | 185.220.101.45 |
| Domain | suspicious-example.com |
| Endpoint | FINANCE-LAPTOP-01 |
| File Hash | SHA256 hash |
| Process | powershell.exe |
| Alert | ALERT-2026-001 |

Supported relationships:

- COMMUNICATES_WITH
- RESOLVES_TO
- CONNECTS_TO
- EXECUTES_ON
- CREATES_FILE
- ASSOCIATED_WITH
- TRIGGERED_ALERT

Graph requirements:

- Different visual styles for different entity types.
- Risk-based node highlighting.
- Directed or undirected relationships where appropriate.
- Clickable nodes.
- Relationship labels.
- Zoom and pan.
- Fit graph to screen.
- Highlight selected node and its immediate connections.
- Highlight suspicious attack paths.
- Display loading and empty states.

Avoid excessive graph complexity. Approximately 20–25 nodes are sufficient for the demo.

### Feature 3: Entity Investigation Panel

When the analyst selects a graph node, display a side panel containing:

- Entity name and type.
- Risk score.
- Risk classification.
- First observed timestamp.
- Last observed timestamp.
- Associated alerts.
- Related entities.
- Evidence and event descriptions.
- Relationships to other nodes.

The evidence must come from the synthetic dataset, not be invented by Claude.

### Feature 4: AI Investigation Assistant

Integrate Claude through the Node.js backend.

When an analyst clicks **Investigate with AI**, provide Claude with:

- Selected entity.
- Related graph nodes.
- Relationships.
- Relevant synthetic events.
- Risk indicators.
- Available evidence.

Claude should generate structured JSON containing:

- Investigation summary.
- Potential attack narrative.
- Suspicious relationships.
- Evidence supporting each observation.
- Confidence level.
- Alternative explanations or limitations.
- Recommended next investigative steps.

Example:

"The endpoint FINANCE-LAPTOP-01 communicated with an external IP address associated with suspicious infrastructure. Shortly afterward, an encoded PowerShell command was observed. These events may indicate malicious activity, although additional endpoint and network telemetry is required to establish intent."

Clearly distinguish observed facts from AI-generated hypotheses.

Claude must never invent graph nodes, relationships, events, or evidence.

### Feature 5: Deterministic Risk Assessment

Implement a simple backend risk engine.

Example scoring:

| Indicator | Score |
|---|---:|
| Known suspicious IP in synthetic dataset | +25 |
| Suspicious domain association | +20 |
| Encoded PowerShell execution | +25 |
| Suspicious file hash association | +20 |
| Related security alert | +10 |

Clamp the final score to 100.

Classification:

- 0–29: Low
- 30–59: Medium
- 60–79: High
- 80–100: Critical

These are illustrative demo scores, not real-world threat intelligence verdicts.

The risk engine must be deterministic. Claude may explain a score but must not independently calculate or override it.

---

## 4. Attack Path Explorer

This is the signature feature that should make the demonstration stand out.

Allow analysts to select an endpoint or alert and highlight a potential attack path.

Example:

External IP  
→ Suspicious Domain  
→ Internal Endpoint  
→ PowerShell Process  
→ Suspicious File Hash  
→ Security Alert

Display the path as a sequence of connected entities.

For each step, show:

- Relationship type.
- Supporting event or evidence.
- Timestamp, if available.
- Why the relationship matters.

Use the label **Potential Attack Path** rather than presenting the sequence as a confirmed attack.

---

## 5. Synthetic Demo Dataset

Create a carefully designed synthetic dataset with interconnected entities.

Do not generate random unrelated entities.

Suggested dataset:

| Entity Type | Count |
|---|---:|
| IP addresses | 5 |
| Domains | 4 |
| Endpoints | 3 |
| File hashes | 3 |
| Processes | 4 |
| Alerts | 3 |
| Total | 22 |

Create realistic relationships between these entities.

### Main demo scenario

Search for:

`185.220.101.45`

The graph should reveal:

1. The IP address communicates with a suspicious domain.
2. The domain resolves to another IP address.
3. An internal endpoint communicates with the suspicious IP.
4. The endpoint executes PowerShell.
5. PowerShell executes an encoded command.
6. A suspicious file is created.
7. An alert is associated with the endpoint.

Include additional benign entities and events to demonstrate that not every connection is malicious.

### Dataset requirements

Every node should have:

- Unique ID.
- Entity type.
- Display name.
- Risk score.
- First seen.
- Last seen.
- Description.
- Evidence references.

Every relationship should have:

- Unique ID.
- Source node.
- Target node.
- Relationship type.
- Timestamp, if available.
- Evidence reference.
- Description.

Every event should have:

- Event ID.
- Timestamp.
- Source entity.
- Target entity, where applicable.
- Event type.
- Description.
- Relevant fields.

Keep all synthetic data in a separate TypeScript fixture file.

---

## 6. Technical Architecture

### Frontend

- Angular standalone components.
- TypeScript.
- Angular Signals for local state.
- Angular HttpClient.
- Cytoscape.js for graph visualization.
- Responsive dark cybersecurity dashboard.

### Backend

- Node.js.
- Express.
- TypeScript.
- REST APIs.
- In-memory synthetic dataset.

### AI

- Anthropic Claude API.
- API key stored exclusively in backend environment variables.
- Structured JSON responses.
- Server-side prompt construction.
- Input validation and error handling.

### Data storage

Use in-memory JSON fixtures.

Do not introduce Neo4j, PostgreSQL, MongoDB, or other databases in the MVP.

### Architecture overview

Angular UI  
→ Node.js REST API  
→ Entity and Graph Services  
→ Synthetic Threat Dataset

Angular UI  
→ Node.js REST API  
→ Investigation Service  
→ Claude API

Risk scoring and graph traversal must be implemented in the backend, independently of Claude.

---

## 7. Proposed Project Structure

```text
threatgraph-ai/
│
├── backend/
│   ├── src/
│   │   ├── server.ts
│   │   ├── routes/
│   │   │   ├── investigation.routes.ts
│   │   │   ├── graph.routes.ts
│   │   │   └── entity.routes.ts
│   │   │
│   │   ├── services/
│   │   │   ├── graph.service.ts
│   │   │   ├── entity.service.ts
│   │   │   ├── risk.service.ts
│   │   │   └── investigation.service.ts
│   │   │
│   │   ├── ai/
│   │   │   ├── claude.service.ts
│   │   │   └── prompts.ts
│   │   │
│   │   ├── data/
│   │   │   └── threat-fixtures.ts
│   │   │
│   │   └── models/
│   │       └── graph.types.ts
│   │
│   ├── package.json
│   └── .env.example
│
├── frontend/
│   └── src/
│       └── app/
│           ├── core/
│           │   ├── models/
│           │   └── services/
│           │
│           ├── features/
│           │   ├── dashboard/
│           │   ├── investigation/
│           │   ├── threat-graph/
│           │   ├── entity-details/
│           │   └── ai-insights/
│           │
│           ├── shared/
│           ├── app.component.ts
│           └── app.config.ts
│
└── README.md
```

You may simplify this structure if necessary to meet the three-hour deadline.

---

## 8. Backend API Contracts

Implement the following endpoints.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Health check |
| GET | `/api/demo` | Load predefined demo |
| GET | `/api/search?q=` | Search entities |
| GET | `/api/entity/:id` | Retrieve entity details |
| GET | `/api/graph/:entityId` | Retrieve connected graph |
| POST | `/api/investigate` | Generate AI investigation |
| POST | `/api/expand` | Expand graph around selected node |

### Graph response

Return a structure compatible with Cytoscape.js:

```json
{
  "nodes": [
    {
      "data": {
        "id": "ip-001",
        "label": "185.220.101.45",
        "type": "ip",
        "riskScore": 85,
        "riskLevel": "critical"
      }
    }
  ],
  "edges": [
    {
      "data": {
        "id": "rel-001",
        "source": "ip-001",
        "target": "domain-001",
        "type": "COMMUNICATES_WITH",
        "label": "Communicates with"
      }
    }
  ]
}
```

### Investigation request

```json
{
  "entityId": "ip-001",
  "includeRelatedEntities": true,
  "includeEvents": true
}
```

### Investigation response

```json
{
  "summary": "Potential suspicious infrastructure activity.",
  "riskLevel": "high",
  "confidence": "medium",
  "attackNarrative": [
    "External infrastructure was observed communicating with an internal endpoint.",
    "The endpoint subsequently executed an encoded PowerShell command."
  ],
  "suspiciousRelationships": [
    {
      "source": "ip-001",
      "target": "endpoint-001",
      "reason": "Observed communication followed by suspicious endpoint activity.",
      "evidenceIds": ["event-001", "event-002"]
    }
  ],
  "recommendedActions": [
    "Review endpoint process execution telemetry.",
    "Inspect the suspicious file hash.",
    "Collect additional DNS and network events."
  ],
  "limitations": [
    "The available dataset is synthetic.",
    "The observed sequence does not independently prove malicious intent."
  ]
}
```

Validate AI responses against a schema before returning them to the frontend.

---

## 9. UI/UX Expectations

Build a polished, professional SOC investigation dashboard.

### Main screen layout

**Top navigation**
- ThreatGraph AI logo.
- Search bar.
- Demo scenario selector.
- Investigation status.

**Left panel**
- Entity search results.
- Entity filters.
- Risk filters.
- Entity type filters.

**Center panel**
- Interactive threat graph.
- Zoom controls.
- Fit graph.
- Highlight attack path.
- Graph legend.

**Right panel**
- Selected entity details.
- Risk score.
- Evidence.
- Relationships.
- AI investigation.

**Bottom or expandable section**
- Investigation timeline.
- Related security events.

### Visual design

Use:

- Dark navy or charcoal background.
- Professional cybersecurity/SOC aesthetic.
- Clear node differentiation.
- Subtle borders.
- Restrained accent colors.
- Green for low risk.
- Amber for medium risk.
- Orange for high risk.
- Red for critical risk.

Avoid excessive animations, gradients, and decorative UI elements.

The graph must remain the primary visual focus.

---

## 10. Three-Hour Implementation Plan

Time-box all implementation decisions.

### Phase 1: Backend foundation (0–30 minutes)

- Initialize Express and TypeScript.
- Create graph types.
- Add synthetic fixtures.
- Implement entity search.
- Implement graph retrieval.
- Test APIs.

**Milestone:** Backend returns a connected graph.

### Phase 2: Interactive graph (30–75 minutes)

- Initialize Angular.
- Install Cytoscape.js.
- Build the dashboard shell.
- Render graph nodes and edges.
- Implement node selection.
- Implement entity details panel.

**Milestone:** Analyst can explore the graph interactively.

### Phase 3: Claude integration (75–120 minutes)

- Configure Anthropic SDK.
- Implement investigation service.
- Create structured prompts.
- Generate investigation summary.
- Show suspicious relationships.
- Show recommended actions.

**Milestone:** Claude explains the graph and available evidence.

### Phase 4: Risk and attack paths (120–155 minutes)

- Implement deterministic risk engine.
- Highlight high-risk entities.
- Implement attack path exploration.
- Show evidence behind relationships.
- Add basic filters.

**Milestone:** Application can explain and visualize a potential attack path.

### Phase 5: Demo preparation (155–180 minutes)

- Fix critical UI issues.
- Verify API integration.
- Test the complete demo workflow.
- Add loading and error states.
- Prepare a concise demonstration.

**Milestone:** End-to-end working MVP.

---

## 11. What NOT to Build

Do not spend time implementing:

- Real VirusTotal integrations.
- Commercial threat-intelligence feeds.
- Google Chronicle integrations.
- Splunk integrations.
- Neo4j.
- Database infrastructure.
- Full MITRE ATT&CK mapping.
- Autonomous agents.
- Automated blocking or remediation.
- Real-time ingestion pipelines.
- Authentication and role-based access.
- Complex multi-agent orchestration.

These are potential future enhancements.

---

## 12. Important Engineering Principles

1. The graph must be built from actual synthetic fixture relationships, not generated by Claude.
2. Risk scoring must be deterministic.
3. Claude must explain available evidence, not manufacture evidence.
4. Clearly distinguish observed facts from AI hypotheses.
5. Every suspicious relationship must reference supporting evidence.
6. Handle missing fields and incomplete telemetry gracefully.
7. Keep the Anthropic API key exclusively on the backend.
8. Do not execute commands or malware from the synthetic dataset.
9. Keep the implementation simple enough to complete in three hours.
10. Prioritize a complete working end-to-end flow over excessive features.

---

## 13. Demo Presentation Flow

The final demonstration should take approximately 2–3 minutes.

### Step 1: Introduce the problem

"Security analysts often investigate disconnected signals across IP addresses, domains, endpoints, processes, and alerts. Understanding how these signals relate can take considerable time."

### Step 2: Search for a suspicious IP

Search:

`185.220.101.45`

Show the connected threat graph.

### Step 3: Explore relationships

Click the suspicious endpoint.

Show its associated IP, domain, process, file hash, and alerts.

### Step 4: Highlight attack path

Click **Explore Attack Path**.

Show the sequence of potentially suspicious activity.

### Step 5: Generate AI investigation

Click **Investigate with AI**.

Claude explains:

- What happened.
- Why the relationships are suspicious.
- Which evidence supports the hypothesis.
- What the analyst should investigate next.

### Step 6: Conclude

"ThreatGraph AI transforms disconnected security signals into an explainable investigation graph, helping analysts understand potential attack relationships faster."

---

## 14. Future Roadmap

If the MVP is successful, future versions could include:

- Importing analyst-provided JSON security events.
- STIX/TAXII threat intelligence integration.
- MITRE ATT&CK technique mapping.
- VirusTotal and other threat intelligence enrichment.
- Neo4j graph persistence.
- SIEM integrations.
- Historical investigation comparison.
- AI-assisted threat hunting.
- Automated investigation report generation.
- Human-approved incident response workflows.

---

## 15. Instructions to Claude: How to Help Build This

Act as a **Principal AI Architect and Senior Full-Stack Engineer**.

Your objective is to help implement ThreatGraph AI within a strict three-hour deadline.

Follow these instructions:

1. Review the architecture and identify anything that is unnecessarily complex.
2. Prioritize a functional end-to-end MVP.
3. Generate complete, runnable code rather than isolated snippets.
4. Provide exact terminal commands and dependency installation steps.
5. Implement the backend before building advanced frontend features.
6. Keep TypeScript types consistent across frontend and backend.
7. Use Angular standalone components.
8. Use Cytoscape.js for graph rendering.
9. Use Claude only for investigation reasoning and explanation.
10. Keep all synthetic fixtures deterministic.
11. Validate all backend requests and AI responses.
12. Do not expose API keys in the frontend.
13. Do not claim that the project integrates with a real SIEM.
14. Avoid spending time on features outside the MVP.

### Execution approach

Work incrementally.

For each phase:

- Explain the intended implementation briefly.
- Provide the exact files to create or modify.
- Provide complete code for each file.
- Provide commands to run.
- Provide a quick validation checklist.
- Identify any likely integration issues.

Do not dump an enormous codebase without considering whether it will compile.

Do not introduce unnecessary libraries.

If a feature threatens the deadline, simplify it while preserving the product experience.

**First task:** Review this specification and propose the leanest technically sound implementation plan. Then generate the complete project scaffold and begin implementation in execution order.

### Definition of Done

The project is considered successful when:

- Angular frontend starts successfully.
- Node backend starts successfully.
- Demo data loads.
- Searching for the sample IP displays a connected graph.
- Selecting a node displays its details and evidence.
- Risk scores are calculated by the backend.
- Attack path highlighting works.
- Claude generates a structured investigation summary.
- AI recommendations are displayed.
- The complete demo works without Chronicle or external threat feeds.

**Final priority: A polished, working investigation experience in three hours—not an overengineered cybersecurity platform.**