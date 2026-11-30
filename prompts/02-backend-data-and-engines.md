# Prompt 02 — Contract, dataset, risk engine, attack path (25 min)

Read `CLAUDE.md` and sections 3, 5 and 6 of `docs/IMPLEMENTATION_PLAN.md`. Then open `prototype/index.html` and find these in its `<script>`: `NODES`, `EVENTS`, `EDGES`, `near`, `RULES`, the risk loop that starts `NODES.forEach(n=>{`, and `attackPath`. You are porting these to TypeScript.

## Files to create (only these)

- `backend/src/models/graph.types.ts`
- `backend/src/data/threat-fixtures.ts`
- `backend/src/services/graph.service.ts`
- `backend/src/services/risk.service.ts`
- `backend/src/scripts/check-engine.ts`

## Tasks

1. **`graph.types.ts`**: copy the contract from plan section 3 exactly.

2. **`threat-fixtures.ts`**: export `ENTITIES: Entity[]`, `RELATIONSHIPS: Relationship[]`, `EVENTS: SecurityEvent[]`. Convert every prototype record; do not add, remove or reword any:
   - Prototype node → `Entity`: `desc`→`description`, `first`→`firstSeen`, `last`→`lastSeen`, `f`→`indicators` (1 becomes `true`), `sev`→`severity`. Convert every `fields` value to a string. Compute `evidenceIds` as the event ids of every relationship that touches the entity (unique, in timestamp order). Expand the `T('08:58:11')` helper into full strings like `'2026-11-27T08:58:11Z'`.
   - Prototype event tuple `[id, ts, type, src, tgt, desc, fields]` → `SecurityEvent` with `sourceId` and `targetId`.
   - Prototype edge tuple `[id, s, t, type, ev, susp, why]` → `Relationship`: `evidenceId`=ev, `suspicious`=Boolean(susp), `why` only when non-empty, `timestamp` = the timestamp of its event. Set `description` to the event's description.
   - Expect 22 entities, 24 events and 27 relationships.

3. **`graph.service.ts`** exports:
   - `getEntity(id)`, `getEvent(id)`, and an adjacency map built once: `entityId → { rel: Relationship, otherId: string }[]`.
   - `near(id, depth, onlySuspicious): Record<string, number>`, a port of the prototype's function.
   - `buildGraph(focusId, scope: '2hop' | 'full'): GraphResponse`. Use `near(focusId, 2, false)` for `2hop`, or all entities for `full`. Include edges only when both ends are included. Edge `label` is the lowercase sentence form of the type (`CONNECTS_TO` → `connects to`). Node data uses `riskScore` and `riskLevel` from the risk service. Include `events` whose source and target are both in the graph, sorted by timestamp.
   - `buildOneHop(id): GraphResponse` (the same thing with depth 1, used by `/api/expand`).
   - `getAttackPath(id): AttackPathResponse`, a port of `attackPath` per plan section 6. Sort steps by timestamp, then by relationship id.

4. **`risk.service.ts`**: a port of the risk loop using the rule table in plan section 5 (full points at 0–1 hop, `Math.floor(points/2)` at 2 hops, alert rule only for severity high or medium). Export `getRisk(id): RiskAssessment` and `getScoredEntity(id): ScoredEntity`. Compute all scores once, lazily on first call, and cache them. Use rule names exactly as in the prototype's `RULES` plus `'Related security alert'`.

5. **`check-engine.ts`**: print one line per entity, `label score level`, in fixture order, then `totals` per level. Then print the attack path for `ep-001` as `steps=<n>` followed by the sequence labels joined with ` > `, and `found` for `ep-003`.

## Acceptance checks (run them)

1. `cd backend && npm run build` succeeds with no type errors.
2. `npm run check` prints exactly the scores in plan section 5 (labels, numbers, levels), with totals critical 1, high 5, medium 5, low 11.
3. `steps=15` for `ep-001`, the sequence starts with `185.220.101.45 > msft-update-cdn.example > invoice-portal.example > FINANCE-LAPTOP-01`, and `ep-003` reports `found=false`.

If any score differs, compare your loop with the prototype line by line. The usual culprits: using all relationships instead of suspicious-only for indicators, or counting the entity itself as its own alert.

## You verify

Run `cd backend && npm run check` and compare it with plan section 5.
