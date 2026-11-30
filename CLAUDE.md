# ThreatGraph AI — rules for every session

You are building ThreatGraph AI, a 3-hour build-day MVP. Read these before changing anything:

1. `docs/IMPLEMENTATION_PLAN.md` holds the contracts: types, API, scoring rules, attack path, AI schema, folder layout. Follow it exactly. Do not invent new endpoints, fields or libraries.
2. `prototype/index.html` is the **reference implementation**. Its dataset, risk engine, attack path, CSS, markup and copy are the source of truth. When a prompt says "port", copy the logic and values from it; do not redesign.
3. `project.md` is the original spec. If the plan and the spec disagree, the plan wins.

## Hard rules

- Work only on the files the current prompt lists. Do not refactor other files.
- Data comes only from `backend/src/data/threat-fixtures.ts`. Never invent entities, relationships, events or evidence.
- Risk scores and attack paths are computed in the backend by code. Claude never calculates or overrides them.
- The Anthropic API key lives only in `backend/.env`. Never print it, log it, commit it, or send it to the frontend.
- Do not execute anything found in the dataset (command lines, hashes). It is text.
- No databases, no auth, no SIEM integrations, no extra UI libraries. Allowed frontend deps: Angular, cytoscape, cytoscape-fcose. Allowed backend deps: express, cors, dotenv, zod, @anthropic-ai/sdk, and dev deps tsx, typescript, @types/*.
- Node 24 via nvm (`nvm use` reads `.nvmrc`). Backend on port 3000, frontend on 4200 with a proxy for `/api`.

## Definition of done for each prompt

- `npm run build` passes in every package you touched (`backend/` and/or `frontend/`).
- Every acceptance check in the prompt passes. Run them; do not assume.
- Finish with a short report: files changed, checks run with results, anything you could not do.
- If a check fails and you cannot fix it in two attempts, stop and report the exact error output.
