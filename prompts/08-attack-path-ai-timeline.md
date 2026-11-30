# Prompt 08 — Attack path tab, AI tab, timeline (30 min)

Read `CLAUDE.md`, section 7 of `docs/IMPLEMENTATION_PLAN.md`, `investigation.store.ts`, and the existing `side-panel` and `timeline` files. In `prototype/index.html`, study `renderPath`, `renderAI`, `STAGES`, `renderTimeline`, `flashEvent`, and the timeline-dimming code at the end of `renderHeader`. Port them.

## Files to create or modify (only these)

- `frontend/src/app/features/side-panel/path-tab.ts` (+ `.html`)
- `frontend/src/app/features/side-panel/ai-tab.ts` (+ `.html`)
- `frontend/src/app/features/timeline/timeline.ts` (+ `.html`)
- `frontend/src/app/core/state/investigation.store.ts`: only add what these components need (for example a cached `pathPreview` for the tab when no path is highlighted)

## Tasks

1. **Path tab**: use `store.path()` when highlighted; otherwise fetch `api.attackPath(activeId)` as a preview.
   - When `found` is false, show the prototype's empty state ("No potential attack path …", with a button that loads `ep-001`).
   - Otherwise show the "Potential attack path · not a confirmed attack" tag, and the headline counting external IPs and alerts on the endpoint (with `.em` spans).
   - Show the chain of pills (each one selects that entity), and a "Highlight on graph" button (`btn primary`) when the path is not yet highlighted.
   - Then the numbered steps: source, relationship and target; the evidence with an "Observed" tag, event id and time; and "Why it matters: …".
   - While highlighting, add the `lit` class to each step in turn every 170 ms, in sync with the graph pulse.
   - When a selected node is on the path, scroll its first step into view.

2. **AI tab**, by state for the active entity:
   - Idle: the headline "Ask Claude to explain what the evidence around <label> suggests.", a line that says how many entities and events Claude receives, and a **Investigate with AI** button.
   - Loading: the four `STAGES` with the done / now / pending styling, driven by the store's `stage`.
   - Done: render the `InvestigationResponse`.
     - The tag is "AI hypothesis". When `meta.source === 'fallback'`, add a visible `tag sus` reading "Offline sample, not live AI (<fallbackReason>)".
     - The summary as `.headline`.
     - A meta row: risk (engine) in the level colour, confidence, and model in mono.
     - Cards: "What probably happened" (a numbered `.nar` list with evidence chips), "Suspicious relationships" (link buttons for the ends, the reason, chips), "Recommended next steps", and "Limitations and alternative explanations".
     - The check line "✓ Evidence check: valid/cited cited IDs exist in the dataset", plus " · N dropped" when `droppedIds` is not empty.
     - A **Run again** button.
     - Clicking an evidence chip sets `store.flashEventId`.
   - Error: a short message and a retry button.

3. **Timeline** (the footer, `:host{display:contents}`): the header "Event timeline", "<n> events · <m> on suspicious relationships", and a Collapse/Expand button. The row shows `store.graph().events` as `.evc` cards, with a red dot for events of suspicious relationships and a green dot otherwise, plus the time, type and description.
   - Cards fade (`dim`) when unrelated to the path, or to the selected entity's relationships.
   - Clicking a card sets `flashEventId`. When `flashEventId` changes, add `on` to that card and scroll it into view; the graph pulses the matching edge. If the graph component does not react to `flashEventId` yet, add a small effect there that pulses the edges whose relationship `evidenceId` matches.
   - After a collapse or expand, call the graph's `cy.resize()`. A simple way: the store holds `timelineOpen`, and the graph component has an effect on it.

## Acceptance checks

1. `npm run build` passes.
2. For `FINANCE-LAPTOP-01`, the Attack path tab lists 15 steps. Clicking "Highlight on graph" lights the steps in order with the graph.
3. Investigate with AI (no key) shows the stages, then the fallback result with the "Offline sample" tag. With the key, it shows a live result with no "Offline" tag, the model name and the evidence check.
4. Clicking an evidence chip highlights the matching timeline card and pulses the edge.
5. `DEV-WS-03`: the path tab shows the empty state, and AI says routine.

## You verify

Run demo script steps 2–4 from plan section 10.
