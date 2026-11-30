# Prompt 03 — REST API (15 min)

Read `CLAUDE.md` and section 4 of `docs/IMPLEMENTATION_PLAN.md`. Read the existing `backend/src/models/graph.types.ts` and `backend/src/services/*.ts`. Do not change the services except to add exports you need.

## Files to create or modify (only these)

- create `backend/src/services/entity.service.ts`
- create `backend/src/routes/api.routes.ts`
- modify `backend/src/server.ts` (mount the router before the error handler)

## Tasks

1. **`entity.service.ts`**:
   - `search(q: string): GraphNodeData[]`, with the matching order from plan section 4 and a maximum of 10 results.
   - `getEntityDetail(id): EntityDetailResponse | null`. List relationships suspicious first, then by timestamp. `direction` is `'out'` when the entity is the source. `alerts` are the directly linked alert entities, scored. `events` are the unique events of its relationships, by timestamp.

2. **`api.routes.ts`**: an express `Router` with every endpoint from plan section 4 except `/api/investigate`, which comes in prompt 04. Rules:
   - Validate inputs with zod: `q` is a non-empty string of at most 200 chars; ids match `/^[a-z]+-\d{3}$/`; `scope` is `'2hop' | 'full'` (default `2hop`).
   - A bad input returns 400 `{ error: 'bad_request', message }`. An unknown id returns 404 `{ error: 'not_found', message: 'Unknown entity <id>' }`.
   - `/api/demo` returns exactly the object in plan section 4.
   - Keep handlers thin: they call the services and return JSON.

3. Mount the router in `server.ts` with `app.use(apiRouter)` (paths include `/api`). Keep `/api/health` working.

## Acceptance checks (run them with the backend running)

```bash
curl -s localhost:3000/api/demo
curl -s "localhost:3000/api/search?q=185.220" | head -c 300
curl -s localhost:3000/api/entity/ep-001 | head -c 400
curl -s "localhost:3000/api/graph/ip-001" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const g=JSON.parse(s);console.log('nodes',g.nodes.length,'edges',g.edges.length,'events',g.events.length)})"
curl -s "localhost:3000/api/graph/ip-001?scope=full" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const g=JSON.parse(s);console.log('nodes',g.nodes.length,'edges',g.edges.length)})"
curl -s localhost:3000/api/attack-path/ep-001 | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const p=JSON.parse(s);console.log(p.found,p.steps.length)})"
curl -s localhost:3000/api/attack-path/ep-003
curl -s -o /dev/null -w "%{http_code}\n" localhost:3000/api/entity/nope-999
curl -s -o /dev/null -w "%{http_code}\n" "localhost:3000/api/search?q="
```

Expected:
- `/api/demo` matches the plan.
- The search returns `ip-001` first.
- The full graph has **22 nodes and 27 edges**. The 2-hop graph of `ip-001` has fewer nodes and includes `ep-001`.
- The attack path prints `true 15`.
- `ep-003` returns `found:false`.
- The last two checks print `404` and `400`.
- `npm run build` passes.

## You verify

Open http://localhost:3000/api/entity/ep-001 in a browser. It should show `risk.score` 90 and `risk.level` "critical".
