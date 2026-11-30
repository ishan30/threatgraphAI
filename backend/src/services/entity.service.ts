import type { EntityDetailResponse, EntityRelationshipView, GraphNodeData, SecurityEvent } from '../models/graph.types';
import { entityById, eventById, adjacency } from './traversal';
import { getScoredEntity } from './risk.service';
import { nodeData } from './graph.service';

const norm = (s: string) => s.toLowerCase();

/** Search order: exact label or id, then label contains, then any field value contains. Max 10. */
export function search(q: string): GraphNodeData[] {
  const query = norm(q.trim());
  if (!query) return [];
  const all = [...entityById.values()];
  const exact = all.filter(e => norm(e.label) === query || e.id === query);
  const labelHit = all.filter(e => !exact.includes(e) && norm(e.label).includes(query));
  const fieldHit = all.filter(e => !exact.includes(e) && !labelHit.includes(e)
    && Object.values(e.fields).some(v => norm(v).includes(query)));
  return [...exact, ...labelHit, ...fieldHit].slice(0, 10).map(e => nodeData(e.id));
}

export function getEntityDetail(id: string): EntityDetailResponse | null {
  const entity = getScoredEntity(id);
  if (!entity) return null;

  const links = adjacency.get(id) ?? [];

  // Suspicious first, then by time.
  const relationships: EntityRelationshipView[] = links
    .map(({ rel, otherId }) => ({
      relationship: rel,
      otherId,
      otherLabel: entityById.get(otherId)?.label ?? otherId,
      direction: (rel.source === id ? 'out' : 'in') as 'out' | 'in',
    }))
    .sort((a, b) => {
      if (a.relationship.suspicious !== b.relationship.suspicious) return a.relationship.suspicious ? -1 : 1;
      return a.relationship.timestamp < b.relationship.timestamp ? -1 : a.relationship.timestamp > b.relationship.timestamp ? 1 : 0;
    });

  const alertIds = [...new Set(links.map(l => l.otherId))]
    .filter(x => entityById.get(x)?.type === 'alert');
  const alerts = alertIds.map(x => getScoredEntity(x)!);

  const eventIds = [...new Set(links.map(l => l.rel.evidenceId))];
  const events: SecurityEvent[] = eventIds
    .map(x => eventById.get(x)!)
    .filter(Boolean)
    .sort((a, b) => (a.timestamp < b.timestamp ? -1 : a.timestamp > b.timestamp ? 1 : 0));

  return { entity, relationships, alerts, events };
}
