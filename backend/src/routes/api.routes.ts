import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { search, getEntityDetail } from '../services/entity.service';
import { buildGraph, buildOneHop, getAttackPath, getEntity } from '../services/graph.service';
import { investigate } from '../services/investigation.service';

export const apiRouter = Router();

const ID = z.string().regex(/^[a-z]+-\d{3}$/, 'entity ids look like ip-001');
const badRequest = (res: Response, message: string) =>
  res.status(400).json({ error: 'bad_request', message });
const notFound = (res: Response, id: string) =>
  res.status(404).json({ error: 'not_found', message: `Unknown entity ${id}` });

const DEMO = {
  defaultFocusId: 'ip-001',
  scenarios: [
    { id: 'ip-001', label: 'Finance laptop intrusion · 185.220.101.45' },
    { id: 'agent-002', label: 'Agent swarm: prompt-injection cascade' },
    { id: 'ep-003', label: 'Benign: dev workstation false positive' },
    { id: 'agent-005', label: 'Benign: calendar agent, routine tool use' },
  ],
};

apiRouter.get('/api/demo', (_req, res) => {
  res.json(DEMO);
});

apiRouter.get('/api/search', (req: Request, res: Response) => {
  const q = z.string().min(1).max(200).safeParse(req.query.q);
  if (!q.success) return badRequest(res, 'Query parameter q is required (1-200 characters)');
  res.json(search(q.data));
});

apiRouter.get('/api/entity/:id', (req: Request, res: Response) => {
  const id = ID.safeParse(req.params.id);
  if (!id.success) return badRequest(res, id.error.issues[0].message);
  const detail = getEntityDetail(id.data);
  if (!detail) return notFound(res, id.data);
  res.json(detail);
});

apiRouter.get('/api/graph/:entityId', (req: Request, res: Response) => {
  const id = ID.safeParse(req.params.entityId);
  if (!id.success) return badRequest(res, id.error.issues[0].message);
  const scope = z.enum(['2hop', 'full']).default('2hop').safeParse(req.query.scope ?? '2hop');
  if (!scope.success) return badRequest(res, 'scope must be 2hop or full');
  if (!getEntity(id.data)) return notFound(res, id.data);
  res.json(buildGraph(id.data, scope.data));
});

apiRouter.get('/api/attack-path/:entityId', (req: Request, res: Response) => {
  const id = ID.safeParse(req.params.entityId);
  if (!id.success) return badRequest(res, id.error.issues[0].message);
  if (!getEntity(id.data)) return notFound(res, id.data);
  res.json(getAttackPath(id.data));
});

apiRouter.post('/api/expand', (req: Request, res: Response) => {
  const body = z.object({ entityId: ID }).safeParse(req.body);
  if (!body.success) return badRequest(res, 'Body must be { "entityId": "ip-001" }');
  if (!getEntity(body.data.entityId)) return notFound(res, body.data.entityId);
  res.json(buildOneHop(body.data.entityId));
});

apiRouter.post('/api/investigate', async (req: Request, res: Response) => {
  const body = z.object({ entityId: ID }).safeParse(req.body);
  if (!body.success) return badRequest(res, 'Body must be { "entityId": "ip-001" }');
  if (!getEntity(body.data.entityId)) return notFound(res, body.data.entityId);
  res.json(await investigate(body.data.entityId));
});
