import type {
  AttackPathResponse, AttackPathStep, GraphNodeData, GraphResponse, RelationshipType, SecurityEvent,
} from '../models/graph.types';
import { RELATIONSHIPS, ENTITIES } from '../data/threat-fixtures';
import { entityById, eventById, near } from './traversal';
import { getRisk } from './risk.service';
import { mitreFor } from '../data/mitre-attack';
import { classifySwarm } from './swarm.service';

export { near } from './traversal';

export function getEntity(id: string) { return entityById.get(id) ?? null; }
export function getEvent(id: string): SecurityEvent | null { return eventById.get(id) ?? null; }

const relLabel = (t: RelationshipType): string => t.toLowerCase().replace(/_/g, ' ');

export function nodeData(id: string): GraphNodeData {
  const e = entityById.get(id);
  if (!e) throw new Error(`Unknown entity ${id}`);
  const risk = getRisk(id);
  return { id, label: e.label, type: e.type, riskScore: risk.score, riskLevel: risk.level, firstSeen: e.firstSeen, lastSeen: e.lastSeen };
}

/** Graph for an explicit set of entity ids: edges only when both ends are in the set. */
function subgraph(focusId: string, scope: '2hop' | 'full' | 'custom', ids: Set<string>): GraphResponse {
  const nodes = [...ids].map(id => ({ data: nodeData(id) }));
  const edges = RELATIONSHIPS
    .filter(r => ids.has(r.source) && ids.has(r.target))
    .map(r => ({
      data: {
        id: r.id, source: r.source, target: r.target, type: r.type,
        label: relLabel(r.type), suspicious: r.suspicious, evidenceId: r.evidenceId,
      },
    }));
  const events = [...eventById.values()]
    .filter(ev => ids.has(ev.sourceId) && (ev.targetId === undefined || ids.has(ev.targetId)))
    .sort((a, b) => (a.timestamp < b.timestamp ? -1 : a.timestamp > b.timestamp ? 1 : 0));
  return { focusId, scope: scope === 'custom' ? '2hop' : scope, nodes, edges, events };
}

/**
 * scope '2hop': everything within 2 hops over all relationships.
 * 'full': everything connected to the focus. The dataset holds separate scenarios
 * (phishing intrusion, agent swarm, benign clusters), so unrelated ones stay out of view.
 */
export function buildGraph(focusId: string, scope: '2hop' | 'full'): GraphResponse {
  if (!entityById.has(focusId)) throw new Error(`Unknown entity ${focusId}`);
  const ids = new Set(Object.keys(near(focusId, scope === 'full' ? ENTITIES.length : 2, false)));
  return subgraph(focusId, scope, ids);
}

/** 1-hop neighbourhood, used by /api/expand. */
export function buildOneHop(focusId: string): GraphResponse {
  if (!entityById.has(focusId)) throw new Error(`Unknown entity ${focusId}`);
  return subgraph(focusId, 'custom', new Set(Object.keys(near(focusId, 1, false))));
}

/**
 * Potential attack path: all suspicious relationships in the connected component of
 * suspicious edges around the entity, ordered by time.
 */
export function getAttackPath(entityId: string): AttackPathResponse {
  const empty: AttackPathResponse = { entityId, found: false, sequence: [], steps: [], swarm: null };
  if (!entityById.has(entityId)) return empty;

  const component = near(entityId, 99, true);
  if (Object.keys(component).length < 2) return empty;

  const edges = RELATIONSHIPS
    .filter(r => r.suspicious && component[r.source] !== undefined)
    .sort((a, b) => (a.timestamp < b.timestamp ? -1 : a.timestamp > b.timestamp ? 1 : a.id < b.id ? -1 : 1));

  const seqIds: string[] = [];
  for (const r of edges) {
    for (const x of [r.source, r.target]) if (!seqIds.includes(x)) seqIds.push(x);
  }

  const steps: AttackPathStep[] = edges.map((r, i) => ({
    order: i + 1,
    relationship: r,
    source: nodeData(r.source),
    target: nodeData(r.target),
    event: eventById.get(r.evidenceId)!,
    why: r.why ?? '',
    mitre: mitreFor(r.id),
  }));

  return { entityId, found: steps.length > 0, sequence: seqIds.map(nodeData), steps, swarm: classifySwarm(entityId) };
}

