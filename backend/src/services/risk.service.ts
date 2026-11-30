import type { Indicators, RiskAssessment, RiskHit, RiskLevel, ScoredEntity } from '../models/graph.types';
import { entityById, adjacency, near } from './traversal';
import { categoriesFor } from './swarm.service';

// Deterministic risk engine. Ported from prototype/index.html (RULES and the risk loop).
// Claude only explains these scores; it never changes them.

const RULES: { key: keyof Indicators; points: number; name: string }[] = [
  { key: 'suspIp', points: 25, name: 'Known suspicious IP in dataset' },
  { key: 'suspDomain', points: 20, name: 'Suspicious domain association' },
  { key: 'encodedPs', points: 25, name: 'Encoded PowerShell execution' },
  { key: 'suspHash', points: 20, name: 'Suspicious file hash association' },
  { key: 'promptInjection', points: 25, name: 'Prompt-injection content in dataset' },
];
// Each agent-swarm category the entity takes part in directly (see swarm.service.ts).
const SWARM_POINTS = 20;
const ALERT_RULE = 'Related security alert';
const ALERT_POINTS = 10;

export function levelFor(score: number): RiskLevel {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 30) return 'medium';
  return 'low';
}

// Full points for an indicator at 0-1 hops; floor(points / 2) at 2 hops.
function weight(points: number, hops: number): number {
  return hops <= 1 ? points : Math.floor(points / 2);
}

// Alerts count only when High or Medium severity (closed false positives add nothing).
const isLiveAlert = (id: string): boolean => {
  const e = entityById.get(id);
  return !!e && e.type === 'alert' && e.severity !== 'low';
};

function computeRisk(id: string): RiskAssessment {
  const dist = near(id, 2, true);
  const order = Object.keys(dist).sort((a, b) => dist[a] - dist[b]);
  const hits: RiskHit[] = [];

  for (const rule of RULES) {
    const via = order.find(x => entityById.get(x)?.indicators[rule.key]);
    if (via !== undefined) {
      const hops = dist[via];
      hits.push({ points: weight(rule.points, hops), rule: rule.name, viaEntityId: via, viaLabel: entityById.get(via)!.label, hops });
    }
  }

  // Related alert: directly linked (any relationship) gives 1 hop; otherwise the nearest
  // live alert within 2 suspicious hops. Flat points, as in the prototype.
  const direct = adjacency.get(id)?.find(n => isLiveAlert(n.otherId));
  if (direct) {
    hits.push({ points: ALERT_POINTS, rule: ALERT_RULE, viaEntityId: direct.otherId, viaLabel: entityById.get(direct.otherId)!.label, hops: 1 });
  } else {
    const viaSusp = order.find(x => x !== id && isLiveAlert(x));
    if (viaSusp !== undefined) {
      hits.push({ points: ALERT_POINTS, rule: ALERT_RULE, viaEntityId: viaSusp, viaLabel: entityById.get(viaSusp)!.label, hops: dist[viaSusp] });
    }
  }

  for (const c of categoriesFor(id)) {
    hits.push({ points: SWARM_POINTS, rule: `Agent swarm pattern: ${c.name}`, viaEntityId: id, viaLabel: entityById.get(id)!.label, hops: 0 });
  }

  const score = Math.min(100, hits.reduce((sum, h) => sum + h.points, 0));
  return { score, level: levelFor(score), hits };
}

let cache: Map<string, RiskAssessment> | null = null;

function allRisks(): Map<string, RiskAssessment> {
  if (!cache) {
    cache = new Map();
    for (const id of entityById.keys()) cache.set(id, computeRisk(id));
  }
  return cache;
}

export function getRisk(id: string): RiskAssessment {
  const r = allRisks().get(id);
  if (!r) throw new Error(`Unknown entity ${id}`);
  return r;
}

export function getScoredEntity(id: string): ScoredEntity | null {
  const entity = entityById.get(id);
  if (!entity) return null;
  return { ...entity, risk: getRisk(id) };
}
