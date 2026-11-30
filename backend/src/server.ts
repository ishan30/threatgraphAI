import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import { apiRouter } from './routes/api.routes';

const app = express();
app.use(cors({ origin: 'http://localhost:4200' }));
app.use(express.json({ limit: '100kb' }));

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    model: process.env.CLAUDE_MODEL ?? 'claude-haiku-5-5',
    aiConfigured: Boolean(process.env.ANTHROPIC_API_KEY),
  });
});

app.use(apiRouter);

app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error('[server]', err.message);
  res.status(500).json({ error: 'internal_error', message: 'Unexpected server error' });
});

const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => console.log(`ThreatGraph API on http://localhost:${port}`));
