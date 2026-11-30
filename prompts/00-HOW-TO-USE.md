# How to run these prompts with Haiku

1. Open a terminal in the project root (the folder that contains `CLAUDE.md`).
2. Start Claude Code on Haiku: `claude --model haiku`. Haiku reads `CLAUDE.md` automatically.
3. Paste **one prompt at a time**, in order, from `01` to `09`. Paste the whole file content.
4. Wait for Haiku's report. Then run the "You verify" commands at the bottom of each prompt yourself. Move on only when they pass.
5. Run `/clear` between prompts. Each prompt is self-contained and tells Haiku what to read, so a fresh context keeps Haiku focused and cheaper.

## Before prompt 01

- Put your key in `backend/.env` yourself once prompt 01 has created the folder: `ANTHROPIC_API_KEY=...`. Do not paste the key into the chat.
- Keep two terminals open for running the apps: `cd backend && npm run dev`, and `cd frontend && npm start`.

## If something breaks

Paste this into the same session (not after `/clear`), filling in the gaps:

```
The acceptance check "<name of check>" fails. Command: <command>. Output:
<paste output>
Fix only what is needed for this check, within the files this prompt allows. Re-run all of this prompt's acceptance checks and report.
```

If Haiku fails twice on the same problem, switch that one prompt to Sonnet (`/model sonnet`), then switch back to Haiku.

## Switching the AI model for the demo

In `backend/.env`, set `CLAUDE_MODEL=claude-sonnet-5-5` (or `claude-opus-5-5`) and restart the backend. Nothing else changes.
