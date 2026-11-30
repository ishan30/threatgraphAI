import Anthropic from '@anthropic-ai/sdk';
import { z } from 'zod';
import type { InvestigationResponse, NarrativeItem, SuspiciousRelationshipFinding } from '../models/graph.types';
import { RELATIONSHIPS } from '../data/threat-fixtures';
import { entityById, eventById, near } from './traversal';
import { getRisk } from './risk.service';
import { getAttackPath } from './graph.service';
import { SYSTEM_PROMPT, buildUserPrompt, AI_OUTPUT_JSON_SCHEMA } from '../ai/prompts';
import { callClaude, aiConfigured, getModel } from '../ai/claude.service';
import { buildFallback } from '../ai/fallback';
import { mitreFor } from '../data/mitre-attack';

export type FallbackReason = 'no_api_key' | 'timeout' | 'api_error' | 'refusal' | 'max_tokens' | 'invalid_output';

// What Claude must return. Validated before anything is trusted.
const AiOutput = z.object({
  summary: z.string().min(1),
  confidence: z.enum(['low', 'medium', 'high']),
  attackNarrative: z.array(z.object({ text: z.string(), evidenceIds: z.array(z.string()) })),
  suspiciousRelationships: z.array(z.object({
    source: z.string(), target: z.string(), reason: z.string(), evidenceIds: z.array(z.string()),
  })),
  recommendedActions: z.array(z.string()),
  limitations: z.array(z.string()),
});
type AiOutputT = z.infer<typeof AiOutput>;

/** Evidence pack: only what the dataset says about the entity's 2-hop neighbourhood. */
export function buildPack(entityId: string) {
  const ids = new Set(Object.keys(near(entityId, 2, false)));
  const risk = getRisk(entityId);
  const focus = entityById.get(entityId)!;

  const entities = [...ids].map(id => {
    const e = entityById.get(id)!;
    const r = getRisk(id);
    return { id, type: e.type, label: e.label, description: e.description, risk: { score: r.score, level: r.level }, indicators: e.indicators };
  });

  const relationships = RELATIONSHIPS
    .filter(r => ids.has(r.source) && ids.has(r.target))
    .map(r => ({ id: r.id, source: r.source, target: r.target, type: r.type, timestamp: r.timestamp, suspicious: r.suspicious, evidenceId: r.evidenceId,
      mitreAttack: mitreFor(r.id).map(t => `${t.id} ${t.name} (${t.tactic})`) }));

  const evidence = [...new Set(relationships.map(r => r.evidenceId))];
  const events = evidence.map(id => {
    const ev = eventById.get(id)!;
    return { id: ev.id, timestamp: ev.timestamp, type: ev.type, description: ev.description };
  }).sort((a, b) => (a.timestamp < b.timestamp ? -1 : 1));

  const path = getAttackPath(entityId);

  return {
    focus: { id: focus.id, type: focus.type, label: focus.label, description: focus.description,
      risk: { score: risk.score, level: risk.level, hits: risk.hits } },
    entities,
    relationships,
    events,
    attackPath: path.found ? path.steps.map(s => s.relationship.id) : [],
    // Deterministic agent-swarm classification (null when no agents are involved).
    agentSwarm: path.swarm && path.swarm.detected
      ? { pattern: path.swarm.pattern, agents: path.swarm.agents, spawnedTasks: path.swarm.spawnedTasks,
          categories: path.swarm.categories.map(c => ({ name: c.name, finding: c.finding, evidenceIds: c.evidenceIds,
            technique: `${c.technique.id} ${c.technique.name}` })) }
      : null,
  };
}

type Pack = ReturnType<typeof buildPack>;

/**
 * Enforces the evidence rules in code. Claude's text is kept only where it points at real
 * evidence and real relationships. The risk score always comes from the engine.
 */
export function enforce(raw: AiOutputT, pack: Pack, entityId: string): InvestigationResponse {
  const risk = getRisk(entityId);
  const validEvidence = new Set(pack.events.map(e => e.id));
  const packEntities = new Set(pack.entities.map(e => e.id));
  // Claude is told to use ids; accept an exact label as a fallback so one slip does not erase a finding.
  const idByLabel = new Map(pack.entities.map(e => [e.label.toLowerCase(), e.id]));
  const resolve = (ref: string): string | null =>
    packEntities.has(ref) ? ref : idByLabel.get(ref.trim().toLowerCase()) ?? null;
  const dropped = new Set<string>();
  let droppedFindings = 0;
  let cited = 0;
  let valid = 0;

  const keepEvidence = (ids: string[]): string[] => {
    const kept: string[] = [];
    for (const id of ids) {
      cited++;
      if (validEvidence.has(id)) { kept.push(id); valid++; } else dropped.add(id);
    }
    return kept;
  };

  const attackNarrative: NarrativeItem[] = [];
  for (const n of raw.attackNarrative) {
    const evidenceIds = keepEvidence(n.evidenceIds);
    if (evidenceIds.length > 0) attackNarrative.push({ text: n.text, evidenceIds });
    else droppedFindings++;
  }

  const suspiciousRelationships: SuspiciousRelationshipFinding[] = [];
  for (const f of raw.suspiciousRelationships) {
    const source = resolve(f.source);
    const target = resolve(f.target);
    const evidence = keepEvidence(f.evidenceIds);
    const realLink = !!source && !!target && pack.relationships.some(r =>
      (r.source === source && r.target === target) || (r.source === target && r.target === source));
    if (realLink && evidence.length > 0) {
      // Merge a repeated finding on the same pair (either direction) instead of listing it twice.
      const same = suspiciousRelationships.find(x =>
        (x.source === source && x.target === target) || (x.source === target && x.target === source));
      if (same) same.evidenceIds = [...new Set([...same.evidenceIds, ...evidence])];
      else suspiciousRelationships.push({ source: source!, target: target!, reason: f.reason, evidenceIds: evidence });
    } else {
      droppedFindings++;
    }
  }

  return {
    entityId,
    summary: raw.summary,
    riskScore: risk.score,
    riskLevel: risk.level,
    confidence: raw.confidence,
    attackNarrative,
    suspiciousRelationships,
    recommendedActions: raw.recommendedActions,
    limitations: raw.limitations,
    meta: {
      source: 'live',
      model: getModel(),
      evidenceCheck: { cited, valid },
      droppedIds: [...dropped],
      droppedFindings,
    },
  };
}

function reasonFor(err: unknown): FallbackReason {
  if (err instanceof Anthropic.APIConnectionTimeoutError) return 'timeout';
  return 'api_error';
}

function logFailure(reason: string, err?: unknown) {
  const status = err instanceof Anthropic.APIError ? ` status=${err.status}` : '';
  const name = err instanceof Error ? err.constructor.name : '';
  console.warn(`[investigate] ${reason}${status} ${name}`.trim());
}

/** Never throws. Live result when possible, labelled fallback otherwise. */
export async function investigate(entityId: string): Promise<InvestigationResponse> {
  if (!aiConfigured()) return buildFallback(entityId, 'no_api_key');

  const pack = buildPack(entityId);
  let response;
  const started = Date.now();
  try {
    response = await callClaude(SYSTEM_PROMPT, buildUserPrompt(pack), AI_OUTPUT_JSON_SCHEMA as unknown as Record<string, unknown>);
  } catch (err) {
    const reason = reasonFor(err);
    logFailure(reason, err);
    return buildFallback(entityId, reason);
  }

  if (response.stop_reason === 'refusal') { logFailure('refusal'); return buildFallback(entityId, 'refusal'); }
  if (response.stop_reason === 'max_tokens') { logFailure('max_tokens'); return buildFallback(entityId, 'max_tokens'); }

  const textBlock = response.content.find(b => b.type === 'text');
  if (!textBlock || textBlock.type !== 'text') { logFailure('invalid_output'); return buildFallback(entityId, 'invalid_output'); }

  let parsed: AiOutputT;
  try {
    parsed = AiOutput.parse(JSON.parse(textBlock.text));
  } catch {
    logFailure('invalid_output');
    return buildFallback(entityId, 'invalid_output');
  }

  const result = enforce(parsed, pack, entityId);
  result.meta.usage = {
    inputTokens: response.usage.input_tokens,
    outputTokens: response.usage.output_tokens,
    durationMs: Date.now() - started,
  };
  return result;
}

