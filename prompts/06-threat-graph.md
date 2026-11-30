# Prompt 06 — Threat graph (25 min)

Read `CLAUDE.md` and section 8 of `docs/IMPLEMENTATION_PLAN.md`. Read `frontend/src/app/core/state/investigation.store.ts` and `core/ui/icons.ts`. In `prototype/index.html`, study the following in its `<script>`: `style()` (cytoscape style), `rgba`, `cv`, `layout`, `paint`, the cytoscape event handlers, the flow animation, the tooltip, `renderToolbar`, `showPath` (pulse and lit steps), and the markup inside `<section class="stage">`. Port them into one Angular component.

## Files to create or modify (only these)

- create `frontend/src/app/features/threat-graph/threat-graph.ts` (+ `.html`)
- modify `frontend/src/app/app.html` to use `<app-threat-graph/>` inside `<section class="stage">`

## Tasks

1. **Template**: the prototype's toolbar `#tb` (scope label with the focus pill, the 2 hops / Full dataset control, a count shown, type chips with icon and count, risk chips; chips are disabled when their count is 0), then `#cy` holding the path buttons (`Highlight attack path` as `btn primary`, `Show all edge labels` with `aria-pressed`), the zoom/fit controls, the overlay (loading spinner while `graphLoading`, a no-match message from `store.error`, "Nothing to show" when filters hide everything), the tooltip and the legend.

2. **Cytoscape setup** in `afterNextRender`:
   ```ts
   import cytoscape from 'cytoscape';
   import fcose from 'cytoscape-fcose';
   cytoscape.use(fcose); // once, at module level
   ```
   Create the instance on the `#cy` element. Port `style()` exactly, reading colours from the CSS variables with the prototype's `cv()` probe technique. Keep all selectors: risk tint plus `mapData` size, glow underlays, suspicious/routine edges, `.lbl`, `.near`, `.onpath` with dashes, `.pulse`, `.faded`, `.sel`, `.hover`.

3. **React to the store with `effect()`**:
   - When `store.graph()` changes: replace the elements (`cy.elements().remove(); cy.add(...)`), applying `hiddenTypes` and `hiddenLevels` by not adding the hidden nodes or their edges. Run the fcose layout with the prototype's options, then fit.
   - When `selectedId`, `path` or `showAllLabels` change: run the ported `paint()` (classes only, no layout).
   - When `path` becomes non-null: animate the fit to `.onpath`, and pulse the edges in order every 170 ms. Skip the pulsing if the user prefers reduced motion.
   - Destroy cytoscape in `ngOnDestroy`, and cancel the `requestAnimationFrame` loop.

4. **Events**: tap a node → `store.select(id)`. Tap the background → `store.clearSelection()`. Tap an edge → set `store.flashEventId` (add this signal to the store if missing; the timeline uses it later). Hovering a node shows the tooltip exactly as in the prototype. Zoom/fit buttons and the label toggle are ported as well. **Highlight attack path** calls `store.showPath()`, or `clearPath()` when a path is shown, and its label switches between the two.

5. **Counts** for chips: count the nodes of the current graph by type or level, before filters.

## Acceptance checks

1. `npm run build` passes.
2. The app shows the 2-hop graph around `185.220.101.45`, with risk-coloured nodes. `FINANCE-LAPTOP-01` is the largest node and glows red.
3. Clicking a node highlights it and its neighbours, fades the rest and shows labels on its edges.
4. Hovering shows the tooltip with type, label, score, level and times.
5. "Full dataset" shows 22 nodes. Turning off the "Low" chip hides the low nodes.
6. **Highlight attack path** turns the path violet with moving dashes and fades everything else. Clicking it again clears the path.

## You verify

Open the app and the prototype side by side. The graph colours, sizes, glow and path animation should match.
