# Prompt 04 — Claude investigation endpoint (25 min)

Read `CLAUDE.md` and section 7 of `docs/IMPLEMENTATION_PLAN.md` carefully. Read `backend/src/models/graph.types.ts`, the services and `api.routes.ts`. In `prototype/index.html`, find `CANNED` and `benign` (the fallback content).

**Important:** the Claude API changed recently. Use **exactly** the call shape below. Do not add `temperature`, `top_p`, `thinking`, `budget_tokens`, an assistant prefill, or `tool_choice`. Some current models return a 400 for these.

## Files to create or modify (only these)

- create `backend/src/ai/prompts.ts`, `backend/src/ai/claude.service.ts`, `backend/src/ai/fallback.ts`
- create `backend/src/services/investigation.service.ts`
- modify `backend/src/routes/api.routes.ts` (add `POST /api/investigate`)

## Tasks

1. **`ai/prompts.ts`** exports `SYSTEM_PROMPT` with this text:

   ```
   You are a senior SOC analyst explaining a security investigation to another analyst.
   You receive an evidence pack: entities, relationships, events and deterministic risk scores from a synthetic dataset.
   Rules:
   - Use only facts in the evidence pack. Never invent entities, relationships, events, indicators or timestamps.
   - Every narrative item and every suspicious relationship must cite one or more event ids from the pack in evidenceIds.
   - Refer to entities by their label. Cite only ids that appear in the pack.
   - Do not calculate or change risk scores; you may explain them.
   - Describe sequences as potential or likely, never as confirmed. Separate what the events show from what you infer.
   - The data is synthetic. Do not claim integration with any real SIEM or threat feed.
   - If the focus entity has no suspicious relationships, say the activity looks routine and keep suspiciousRelationships empty.
   - Keep it tight: summary at most 2 sentences, 3-6 narrative items, at most 6 recommended actions, 2-4 limitations.
   - Recommended actions are investigative steps for a human analyst. Never instruct to execute samples or commands from the data.
   ```

   It also exports `buildUserPrompt(pack: object): string`, which returns `'Investigate the focus entity using only this evidence pack.\n\n<evidence_pack>\n' + JSON.stringify(pack, null, 2) + '\n</evidence_pack>'`.

   It also exports `AI_OUTPUT_JSON_SCHEMA`, the JSON schema for `{ summary, confidence, attackNarrative[{text, evidenceIds[]}], suspiciousRelationships[{source, target, reason, evidenceIds[]}], recommendedActions[], limitations[] }`. `confidence` is an enum `low|medium|high`. Every object has `"additionalProperties": false` and lists all of its properties in `required`.

2. **`ai/claude.service.ts`**:
   ```ts
   import Anthropic from '@anthropic-ai/sdk';
   const client = new Anthropic(); // reads ANTHROPIC_API_KEY from env
   export const MODEL = process.env.CLAUDE_MODEL ?? 'claude-haiku-5-5';
   export async function callClaude(system: string, user: string, schema: Record<string, unknown>) {
     const effort = (process.env.CLAUDE_EFFORT ?? 'medium') as 'low' | 'medium' | 'high';
     const response = await client.messages.create(
       {
         model: MODEL,
         max_tokens: 8000,
         system,
         messages: [{ role: 'user', content: user }],
         output_config: { effort, format: { type: 'json_schema', schema } },
       },
       { timeout: 45_000, maxRetries: 1 },
     );
     return response; // caller checks stop_reason and reads the text block
   }
   ```
   If TypeScript complains about the `output_config` types, keep the same object and cast only that property (`as any`), with a one-line comment. Do not change its shape.

3. **`ai/fallback.ts`**: `buildFallback(entityId, reason): InvestigationResponse`. Port `CANNED` (for entities on an attack path, which you can check with `getAttackPath(id).found`) and `benign(n)` (for the rest) from the prototype. Convert `[[x]]` markers to plain text, narrative tuples to `{text, evidenceIds}`, and rel tuples to `{source, target, reason, evidenceIds}`. Set `confidence: 'medium'`, the engine's risk, and `meta: { source: 'fallback', model: MODEL, fallbackReason: reason, evidenceCheck, droppedIds: [] }`.

4. **`services/investigation.service.ts`**: `investigate(entityId): Promise<InvestigationResponse>`.
   - Build the evidence pack exactly as described in plan section 7.
   - If `ANTHROPIC_API_KEY` is empty, return `buildFallback(id, 'no_api_key')`.
   - Call Claude. If `stop_reason` is `'refusal'` or `'max_tokens'`, return the fallback with that reason. Otherwise find the first block with `type === 'text'`, `JSON.parse` it, and validate it with a zod schema matching the output. A parse or validation failure means `invalid_output`.
   - Apply every enforcement rule from plan section 7 (drop unknown evidence ids, drop narrative items left with no evidence, drop findings that are not real relationships, overwrite the risk, fill `meta` with `source: 'live'`).
   - Catch errors: `Anthropic.APIConnectionTimeoutError` → `timeout`, any other `Anthropic.APIError` → `api_error`, anything else → `api_error`. Log `[investigate] <reason> <status?>` only, never the key or the full pack.

5. **Route** `POST /api/investigate`: validate the body with zod as `{ entityId: string }` matching the id regex. Unknown id → 404. Otherwise return 200 with `await investigate(id)`.

## Acceptance checks (run them)

1. `npm run build` passes.
2. Temporarily run without a key (`ANTHROPIC_API_KEY= npm run dev`):
   `curl -s -X POST localhost:3000/api/investigate -H 'content-type: application/json' -d '{"entityId":"ep-001"}'` returns `meta.source:"fallback"`, `fallbackReason:"no_api_key"`, 5 narrative items and `riskScore` 90.
3. The same call for `ep-003` returns a benign summary with no suspicious relationships.
4. `-d '{"entityId":"x"}'` returns 400, and `-d '{"entityId":"ep-999"}'` returns 404.
5. With the real key in `backend/.env` (run `npm run dev` normally), the call for `ep-001` returns `meta.source:"live"` within 45 s, `evidenceCheck.valid` > 0, and `riskLevel:"critical"`. If it returns a fallback, report `fallbackReason` and the logged status. Do not print the key.

## You verify

Run check 5 yourself, then read the summary and narrative. Every evidence id should be an `ev-xx` from the dataset.
