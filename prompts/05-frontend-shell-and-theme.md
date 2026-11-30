# Prompt 05 — Frontend shell, theme, API service, store (20 min)

Read `CLAUDE.md` and sections 2, 3 and 8 of `docs/IMPLEMENTATION_PLAN.md`. Open `prototype/index.html`: its `<style>` block and the HTML markup between `<header class="top">` and `</footer>` are your reference. Use Angular 22 standalone components, `signal`/`computed`, the `@if`/`@for` control flow and `inject()`. Do not use NgModules.

## Files to create or modify (only these)

- `frontend/src/styles.scss`: replace its contents
- `frontend/src/app/core/models/graph.types.ts`: an identical copy of `backend/src/models/graph.types.ts`
- `frontend/src/app/core/services/api.service.ts`
- `frontend/src/app/core/state/investigation.store.ts`
- `frontend/src/app/core/ui/icons.ts`
- `frontend/src/app/features/top-bar/top-bar.ts` (+ `.html`)
- `frontend/src/app/features/timeline/timeline.ts` (+ `.html`), a placeholder for now
- `frontend/src/app/app.ts`, `app.html`, `app.config.ts`

## Tasks

1. **`styles.scss`**: copy the prototype's whole `<style>` block content verbatim (without the `<style>` tags). Then add `app-root{display:contents}` so the prototype's grid on `body` keeps working (`body` → header / main / footer). Components use the prototype's class names; do not write per-component styles unless needed for `:host{display:contents}`.

2. **`icons.ts`**: export `ICON_PATHS` (the prototype's `ICON` object, using the shield alert icon), `iconSvg(type, color='currentColor')` and `iconDataUri(type, color)`, ported from the prototype's `icon` and `iconUri`. Export `TYPE_META`, which maps type to `{ name, shape }` (from the prototype's `TYPES`), plus `REL_LABEL`, `LEVEL_LABEL` and `levelVar(level)` (from `REL`, `LV`, `lvVar`).

3. **`api.service.ts`** (`providedIn: 'root'`, `HttpClient`): `health()`, `demo()`, `search(q)`, `entity(id)`, `graph(id, scope)`, `attackPath(id)`, `investigate(id)`. Each returns a typed `Observable` matching the contract. Use relative `/api/...` URLs; the proxy handles them.

4. **`investigation.store.ts`** (`providedIn: 'root'`): signals per plan section 8:
   - `focusId`, `selectedId`, `scope`, `hiddenTypes` (Set), `hiddenLevels` (Set), `graph` (GraphResponse | null), `detail` (EntityDetailResponse | null), `path` (AttackPathResponse | null, set only while the path is highlighted), `showAllLabels`, `tab` ('details' | 'path' | 'ai'), `ai` (Record<id, {status, stage, result?}>), `flow` ({search, select, path, ai} booleans, search starts true), `status` ({text, busy}), `graphLoading`, and `error` (string | null).
   - `computed`: `activeId` (selected ?? focus) and `activeNode` (that node's GraphNodeData from the graph).
   - Methods:
     - `loadFocus(id)`: sets status, `graphLoading`, focus = selected = id, path null, scope 2hop; fetches the graph and the detail.
     - `setScope(s)`: refetches the graph.
     - `select(id)`: if the path includes id, keep the path; otherwise clear it. Fetches the detail and sets `flow.select`. If id is not in the current graph, call `loadFocus(id)`.
     - `toggleType(t)` and `toggleLevel(l)`.
     - `showPath()`: fetches the attack path for `activeId`. If `found`, sets `path` and `flow.path`, and switches to scope `full` when a path node is missing from the graph. Sets tab `path`.
     - `clearPath()`, `clearSelection()`.
     - `runAi(id)`: sets status loading and stage 0, advances `stage` every 600 ms up to 3 with `setInterval` while the request runs, then stores the result, sets `flow.ai` and clears the interval. On HTTP error, status `error`.
   - On construction: call `api.demo()`, then `loadFocus(defaultFocusId)`.

5. **`top-bar`**: the prototype's header markup (brand SVG, search form with the `/` hint and a datalist fed from search results, scenario `<select>` fed from `/api/demo`, demo tracker `#flow`, status pill, "Synthetic data" badge). On submit, call `api.search(q)`. If there are results, `store.loadFocus(results[0].id)`; if not, set `store.error` to the prototype's "No entity matches" text. Add a `@HostListener('document:keydown')` for `/` (focus search) and `Escape` (clear the path, or else the selection), ported from the prototype.

6. **`app.html`**: `<app-top-bar/>`, then `<main>` with `<section class="stage">` (a placeholder text "graph" for now) and `<aside class="side">` (placeholder), then `<app-timeline/>`. Use `:host{display:contents}` on components that render the header, main or footer, so the body grid works.

## Acceptance checks

1. `npm run build` passes.
2. With the backend and `npm start` running, http://localhost:4200 shows the black top bar matching the prototype (brand, search, scenario select, tracker, status "Graph loaded · N entities").
3. Choosing the benign scenario updates the status and focus, which you can see in the status text.
4. Searching `nothing-here` shows the no-match message.

## You verify

Open the app next to the prototype. The top bar should look the same: fonts, black background, raised buttons.
