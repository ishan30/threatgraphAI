import { ENTITIES, RELATIONSHIPS, EVENTS } from '../data/threat-fixtures';
import type { Entity, Relationship, SecurityEvent } from '../models/graph.types';

// Shared lookups and graph traversal. Kept separate so risk.service and graph.service
// do not import each other.

export const entityById = new Map<string, Entity>(ENTITIES.map(e => [e.id, e]));
export const eventById = new Map<string, SecurityEvent>(EVENTS.map(e => [e.id, e]));
export const relationshipById = new Map<string, Relationship>(RELATIONSHIPS.map(r => [r.id, r]));

export interface Neighbour { rel: Relationship; otherId: string; }

// Undirected adjacency: every relationship is visible from both of its ends.
export const adjacency = new Map<string, Neighbour[]>();
for (const e of ENTITIES) adjacency.set(e.id, []);
for (const r of RELATIONSHIPS) {
  adjacency.get(r.source)?.push({ rel: r, otherId: r.target });
  adjacency.get(r.target)?.push({ rel: r, otherId: r.source });
}

/** Breadth-first search. Returns { entityId: hops }, with the start entity at 0. */
export function near(startId: string, depth: number, onlySuspicious: boolean): Record<string, number> {
  const dist: Record<string, number> = { [startId]: 0 };
  let frontier = [startId];
  for (let k = 1; k <= depth; k++) {
    const next: string[] = [];
    for (const x of frontier) {
      for (const { rel, otherId } of adjacency.get(x) ?? []) {
        if ((!onlySuspicious || rel.suspicious) && dist[otherId] === undefined) {
          dist[otherId] = k;
          next.push(otherId);
        }
      }
    }
    frontier = next;
  }
  return dist;
}
