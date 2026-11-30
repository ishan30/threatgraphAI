# Prompt 07 — Side panel header and Entity details tab (15 min)

Read `CLAUDE.md`, then `investigation.store.ts` and `core/ui/icons.ts`. In `prototype/index.html`, study `renderHeader`, `renderDetails`, `evList`, `nodeLink`, and the `<aside class="side">` markup. Port them.

## Files to create or modify (only these)

- create `frontend/src/app/features/side-panel/side-panel.ts` (+ `.html`): the header, tabs, and the pane that switches tabs
- create `frontend/src/app/features/side-panel/details-tab.ts` (+ `.html`)
- create placeholder `path-tab.ts` and `ai-tab.ts` that each render "Coming next"
- modify `frontend/src/app/app.html` to place `<app-side-panel/>` inside `<aside class="side">`, or make the component render the aside itself with `:host{display:contents}`

## Tasks

1. **Header** (`.ph`): the type icon and name, plus " · search focus" when the entity is the focus. The label (mono for ip and hash). The score and level in the level colour (`var(--low|--med|--high|--crit)` via `levelVar`). Two buttons: **Explore attack path** (`store.showPath()`; its label becomes "Attack path shown" while a path is shown) and **Investigate with AI** (`btn ai`; it runs `store.runAi(activeId)`, or opens the AI tab if a result already exists, and then reads "View AI investigation").

2. **Tabs**: Entity details / Attack path / AI investigation, bound to `store.tab`. The AI tab shows the green `.rd` dot when a result exists for the active entity.

3. **Details tab**, from `store.detail()`, ported from `renderDetails`:
   - The description.
   - A "Risk breakdown" card: the meter with a marker at `score%`, ticks 0/30/60/80/100, and the "Why this score · rule engine, not AI" list. Each hit shows `+points`, the rule, and "this entity" or "via <label> · N hop(s)", with " · half weight" when hops is 2. If there are no hits, show the prototype's empty text.
   - A facts card: first seen, last seen, every `fields` entry (mono for SHA256, Command line and File).
   - Associated alerts with severity tags.
   - Relationships (n): direction arrow, type, other entity as a link button, a suspicious tag, and the time.
   - Evidence (n events), each tagged "Observed".
   - Link buttons call `store.select(otherId)`.
   - Format times like the prototype's `fmt` (for example `27 Nov 09:12:40`, in UTC). Put that in a small shared `formatTs` function in `core/ui/icons.ts`.

4. While `detail()` is loading, show a short skeleton: three grey bars using the existing `.card` class.

## Acceptance checks

1. `npm run build` passes.
2. Clicking `FINANCE-LAPTOP-01` shows **90 · Critical risk** in the header, the breakdown hits (+25 suspicious IP via 185.220.101.45 · 1 hop, and so on), 2 alerts, its relationships and its evidence.
3. Clicking a relationship link moves the selection to that entity, and the graph highlight follows.
4. `8.8.8.8` shows 0 Low with no breakdown hits.

## You verify

Compare the panel with the prototype's Entity details tab for `FINANCE-LAPTOP-01`.
