# Prompt 09 — Polish, states, demo rehearsal (15 min)

Read `CLAUDE.md` and sections 8 and 10 of `docs/IMPLEMENTATION_PLAN.md`. Do not add features. This prompt is for fixing what the demo script exposes.

## Files you may modify

Any file under `frontend/src/app/` or `backend/src/`, but only to fix the issues found below. Keep every change minimal.

## Tasks

1. **Demo tracker**: confirm that `flow` ticks Search on load, Select entity on a node click, Attack path on highlight, and AI investigation when a result arrives. The next pending step is highlighted (`next` class).
2. **States**: check each one and fix it if missing.
   - The graph loading spinner.
   - The no-match search overlay.
   - "Nothing to show" when filters hide everything.
   - The path empty state.
   - The AI loading stages.
   - The AI error with a retry button.
   - Backend down: the status pill reads "Backend unreachable" and the graph overlay explains how to start it (`cd backend && npm run dev`).
3. **Missing fields**: any entity without `fields`, with an empty description, or with no relationships must render without errors or "undefined". Check `10.20.4.17` and `accounts.google.com`.
4. **Responsive**: at about 800 px wide, the layout stacks (graph, then panel, then timeline) the way the prototype's media queries do, with no horizontal page scroll.
5. **Console**: the browser console has no errors or warnings during the demo script, other than Angular dev-mode notices.
6. **Rehearsal**: run the demo script in plan section 10 end to end, twice, once with the API key and once without (fallback). Fix anything that breaks.
7. Write `README.md` in the project root: what the project is (one paragraph, synthetic data, no real SIEM), prerequisites (Node 24 via nvm), setup (`npm i` in both folders, the `.env` keys from `.env.example`), run commands (two terminals), how to switch `CLAUDE_MODEL`, the demo script, and the architecture in 5 bullets. Do not include any API key.

## Acceptance checks

1. `npm run build` passes in `backend/` and `frontend/`.
2. Every demo script step passes both with and without the key.
3. No console errors.
4. `git status` (if git is initialised) does not show `backend/.env`.

## You verify

Run the demo script yourself, timing it. It should fit in 2–3 minutes. Before presenting, set `CLAUDE_MODEL=claude-sonnet-5-5` in `backend/.env` and restart the backend.
