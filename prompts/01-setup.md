# Prompt 01 — Project setup (10 min)

Read `CLAUDE.md` and sections 1, 2 and 4 of `docs/IMPLEMENTATION_PLAN.md`. Then set up both projects. Do not write any application features yet.

## Tasks

1. Create `.nvmrc` in the project root containing `24`. Run `source ~/.nvm/nvm.sh && nvm install 24 && nvm use 24` and confirm that `node -v` prints v24.x. Run every later npm or npx command in a shell where Node 24 is active (prefix commands with `source ~/.nvm/nvm.sh && nvm use 24 >/dev/null &&`).

2. **Backend** in `backend/`:
   - `npm init -y`, then `npm i express cors dotenv zod @anthropic-ai/sdk` and `npm i -D typescript tsx @types/express @types/cors @types/node`.
   - `tsconfig.json`: `"target": "ES2022"`, `"module": "commonjs"`, `"moduleResolution": "node"`, `"esModuleInterop": true`, `"strict": true`, `"outDir": "dist"`, `"rootDir": "src"`, `"skipLibCheck": true`, `"resolveJsonModule": true`.
   - `package.json` scripts: `"dev": "tsx watch src/server.ts"`, `"build": "tsc -p tsconfig.json"`, `"start": "node dist/server.js"`, `"check": "tsx src/scripts/check-engine.ts"`. Do not set `"type": "module"`.
   - `.env.example` with these lines:
     ```
     ANTHROPIC_API_KEY=
     CLAUDE_MODEL=claude-haiku-5-5
     CLAUDE_EFFORT=medium
     PORT=3000
     ```
   - Create an empty `backend/.env` with the same keys, and add a `.gitignore` in the root containing `node_modules`, `dist`, `.env` and `.angular`.
   - `src/server.ts`: `import 'dotenv/config'`, express app, `cors({ origin: 'http://localhost:4200' })`, `express.json({ limit: '100kb' })`, and `GET /api/health` returning `{ status: 'ok', model: process.env.CLAUDE_MODEL ?? 'claude-haiku-5-5', aiConfigured: Boolean(process.env.ANTHROPIC_API_KEY) }`. Add a final error-handling middleware that returns `{ error: 'internal_error', message: 'Unexpected server error' }` with status 500 and logs `err.message` only. Listen on `PORT` (default 3000).
   - Create the empty folders from plan section 2 (`models`, `data`, `services`, `ai`, `routes`, `scripts`).

3. **Frontend** in `frontend/`:
   - From the project root: `npx -y @angular/cli@22 new frontend --style=scss --ssr=false --skip-git --skip-tests --defaults`. If the CLI still asks questions, answer: no SSR, SCSS, no AI tooling configuration, no zoneless prompt changes (accept defaults).
   - `cd frontend && npm i cytoscape cytoscape-fcose && npm i -D @types/cytoscape`.
   - Create `frontend/src/types/cytoscape-fcose.d.ts` with `declare module 'cytoscape-fcose';`.
   - Create `proxy.conf.json`: `{ "/api": { "target": "http://localhost:3000", "secure": false } }`, and set it as `proxyConfig` in the `serve` target options of `angular.json`.
   - In `angular.json`, under build options, add `"allowedCommonJsDependencies": ["cytoscape", "cytoscape-fcose", "cose-base", "layout-base"]`. Raise the `initial` budget to `maximumWarning: "2mb"`, `maximumError: "3mb"`.
   - In `src/index.html`, set the title to `ThreatGraph AI` and add the Google Fonts link from the prototype (Manrope 400–800 and JetBrains Mono 400;500).
   - Replace the generated app template with a single `<p>ThreatGraph AI</p>` for now. In `app.config.ts`, add `provideHttpClient()`.

## Constraints

- Do not create any other files or features.
- Use exactly the scripts and ports above.

## Acceptance checks (run them)

1. `cd backend && npm run build` succeeds.
2. Start the backend (`npm run dev`, in the background), then `curl -s localhost:3000/api/health` returns JSON with `"status":"ok"`.
3. `cd frontend && npm run build` succeeds.
4. Start the frontend (`npm start`, in the background), then `curl -s localhost:4200/api/health` returns the same JSON through the proxy.
5. Stop both servers when done.

## You verify

`cat .gitignore` contains `.env`, and `curl -s localhost:4200/api/health` works while both apps run.
