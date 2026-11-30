import type { Relationship, SwarmAssessment, SwarmCategory } from '../models/graph.types';
import { RELATIONSHIPS } from '../data/threat-fixtures';
import { TECHNIQUES as T } from '../data/mitre-attack';
import { entityById, eventById, near } from './traversal';

// Deterministic agent-swarm classifier. Each category is a rule over the dataset's fields
// (allowlists, credential owners, spawn counts, watchlisted destinations), never a guess.
// Claude explains the result; it never sets or changes it.

/** Sub-agent tasks spawned in one burst at or above this count count as runaway fan-out. */
export const FAN_OUT_THRESHOLD = 20;

const label = (id: string) => entityById.get(id)?.label ?? id;
const isAgent = (id: string) => entityById.get(id)?.type === 'agent';

function spawnedTasks(r: Relationship): number {
  const n = Number(eventById.get(r.evidenceId)?.fields['Tasks spawned'] ?? 0);
  return Number.isFinite(n) ? n : 0;
}

function category(
  key: SwarmCategory['key'], name: string, finding: string, rels: Relationship[], technique: SwarmCategory['technique'],
): SwarmCategory {
  return {
    key, name, finding, technique,
    relationshipIds: rels.map(r => r.id),
    evidenceIds: [...new Set(rels.map(r => r.evidenceId))],
  };
}

const memo = new Map<string, SwarmAssessment | null>();

/** Classifies the connected component of suspicious relationships around the entity. */
export function classifySwarm(entityId: string): SwarmAssessment | null {
  if (memo.has(entityId)) return memo.get(entityId)!;
  const component = near(entityId, 99, true);
  const ids = Object.keys(component);
  const agents = ids.filter(isAgent);
  if (agents.length === 0) { memo.set(entityId, null); return null; }

  const rels = RELATIONSHIPS
    .filter(r => r.suspicious && component[r.source] !== undefined && component[r.target] !== undefined)
    .sort((a, b) => (a.timestamp < b.timestamp ? -1 : 1));
  const of = (type: Relationship['type']) => rels.filter(r => r.type === type);
  const categories: SwarmCategory[] = [];

  // 1. Prompt injection that crosses an agent boundary: an agent reads content flagged as
  //    prompt injection, then delegates work to another agent.
  for (const read of of('READS')) {
    const doc = entityById.get(read.target);
    if (!isAgent(read.source) || !doc?.indicators.promptInjection) continue;
    const handoffs = of('DELEGATES_TO').filter(d => d.source === read.source && isAgent(d.target));
    if (handoffs.length === 0) continue;
    categories.push(category('prompt_injection_propagation', 'Prompt-injection propagation',
      `${label(read.source)} read ${doc.label}, which carries prompt-injection content, then delegated work to ${handoffs.map(d => label(d.target)).join(', ')}.`,
      [read, ...handoffs], T.injectExec));
  }

  // 2. Credential misuse: an agent uses a credential issued to a different agent.
  const misused = of('USES_CREDENTIAL').filter(r => {
    const owner = entityById.get(r.target)?.issuedTo;
    return isAgent(r.source) && !!owner && owner !== r.source;
  });
  if (misused.length) {
    categories.push(category('credential_misuse', 'Credential misuse across agents',
      misused.map(r => `${label(r.source)} used ${label(r.target)}, issued to ${label(entityById.get(r.target)!.issuedTo!)}.`).join(' '),
      misused, T.appToken));
  }

  // 3. Tool calls outside the calling agent's allowlist.
  const offList = of('CALLS_TOOL').filter(r => {
    const allowed = entityById.get(r.source)?.allowedTools;
    return isAgent(r.source) && !!allowed && !allowed.includes(r.target);
  });
  if (offList.length) {
    categories.push(category('tool_outside_allowlist', 'Tool use outside allowlist',
      offList.map(r => `${label(r.source)} called ${label(r.target)}, which is not on its allowlist.`).join(' '),
      offList, T.pluginAbuse));
  }

  // 4. Runaway fan-out: one agent spawns at least FAN_OUT_THRESHOLD sub-agent tasks in a burst.
  const bursts = of('SPAWNS').filter(r => spawnedTasks(r) >= FAN_OUT_THRESHOLD);
  if (bursts.length) {
    categories.push(category('runaway_fan_out', 'Runaway agent fan-out',
      bursts.map(r => {
        const ev = eventById.get(r.evidenceId)!;
        return `${label(r.source)} spawned ${spawnedTasks(r)} sub-agent tasks in ${ev.fields['Window seconds'] ?? '?'} seconds (threshold ${FAN_OUT_THRESHOLD}).`;
      }).join(' '),
      bursts, T.costHarvest));
  }

  // 5. Exfiltration: a tool used by an agent sends data to a watchlisted destination.
  const toolsUsed = new Set(of('CALLS_TOOL').filter(r => isAgent(r.source)).map(r => r.target));
  const out = rels.filter(r => toolsUsed.has(r.source) && entityById.get(r.target)?.indicators.suspDomain);
  if (out.length) {
    const callers = of('CALLS_TOOL').filter(r => out.some(o => o.source === r.target));
    categories.push(category('exfiltration', 'Data exfiltration via agent tool',
      out.map(r => `${label(r.source)} sent data to ${label(r.target)}, a watchlisted destination.`).join(' '),
      [...callers, ...out], T.exfilWeb));
  }

  const has = (k: SwarmCategory['key']) => categories.some(c => c.key === k);
  const pattern = !categories.length ? 'No agent attack pattern'
    : has('prompt_injection_propagation') ? 'Prompt-injection cascade'
    : has('runaway_fan_out') ? 'Runaway agent swarm'
    : has('credential_misuse') ? 'Delegated privilege abuse'
    : 'Agent policy violation';

  const result: SwarmAssessment = {
    detected: categories.length > 0,
    pattern,
    agents: agents.length,
    spawnedTasks: of('SPAWNS').reduce((sum, r) => sum + spawnedTasks(r), 0),
    categories,
  };
  memo.set(entityId, result);
  return result;
}

/** Categories whose relationships touch the entity directly. Used by the risk engine. */
export function categoriesFor(entityId: string): SwarmCategory[] {
  const swarm = classifySwarm(entityId);
  if (!swarm) return [];
  return swarm.categories.filter(c => c.relationshipIds.some(id => {
    const r = RELATIONSHIPS.find(x => x.id === id)!;
    return r.source === entityId || r.target === entityId;
  }));
}
