import type { InvestigationResponse, NarrativeItem, SuspiciousRelationshipFinding } from '../models/graph.types';
import { entityById, eventById, adjacency } from '../services/traversal';
import { getRisk } from '../services/risk.service';
import { getAttackPath } from '../services/graph.service';
import { getModel } from './claude.service';

// Labelled offline sample. Content ported from prototype/index.html (CANNED and benign()).
// The UI must say "Offline sample, not live AI" whenever meta.source is 'fallback'.

const CANNED = {
  summary: 'FINANCE-LAPTOP-01 shows a sequence consistent with a phishing-led intrusion: a link click, encoded PowerShell, a dropped DLL, then regular beaconing to a second server.',
  confidence: 'medium' as const,
  narrative: [
    { text: 'The user opened a link to invoice-portal.example, which resolved to 185.220.101.45.', evidenceIds: ['ev-01', 'ev-02'] },
    { text: 'About 14 minutes later outlook.exe spawned a hidden powershell.exe with an encoded command, raising ALERT-2026-001.', evidenceIds: ['ev-04', 'ev-05', 'ev-06'] },
    { text: 'PowerShell received about 412 KB from 185.220.101.45 and wrote invoice_update.dll to a public folder.', evidenceIds: ['ev-07', 'ev-08'] },
    { text: 'rundll32.exe loaded the DLL and wrote a second file, which suggests a staged payload.', evidenceIds: ['ev-09', 'ev-10', 'ev-11'] },
    { text: 'The laptop then resolved msft-update-cdn.example and contacted 45.133.1.20 every ~60 seconds, a pattern typical of command-and-control.', evidenceIds: ['ev-13', 'ev-14'] },
  ] as NarrativeItem[],
  relationships: [
    { source: 'dom-002', target: 'ip-001', reason: 'Phishing link domain hosted on watchlisted infrastructure.', evidenceIds: ['ev-02'] },
    { source: 'proc-001', target: 'proc-002', reason: 'A mail client spawning hidden, encoded PowerShell is rarely legitimate.', evidenceIds: ['ev-04', 'ev-05'] },
    { source: 'proc-003', target: 'hash-001', reason: 'rundll32 loaded a DLL written minutes earlier to a public folder.', evidenceIds: ['ev-08', 'ev-09'] },
    { source: 'dom-001', target: 'ip-002', reason: 'Look-alike domain resolving to the beacon destination.', evidenceIds: ['ev-13', 'ev-14'] },
  ] as SuspiciousRelationshipFinding[],
  actions: [
    'Pull the full process tree and script-block logs for powershell.exe (PID 7788).',
    'Decode the -enc argument in an isolated sandbox. Do not run it.',
    'Search all endpoints for both SHA256 hashes and for connections to 45.133.1.20.',
    'Check which other finance mailboxes received the invoice-portal.example email.',
    'Propose isolating FINANCE-LAPTOP-01 for analyst approval.',
  ],
  limits: [
    'All data is synthetic; nothing here is a real threat-intel verdict.',
    'The link between 185.220.101.45 and msft-update-cdn.example rests on one passive-DNS observation.',
    'No memory or script-block telemetry, so the payload’s behaviour is inferred, not observed.',
    'The sequence fits an intrusion but does not prove intent on its own.',
  ],
};

function evidenceCheck(ids: string[]) {
  return { cited: ids.length, valid: ids.filter(x => eventById.has(x)).length };
}

export function buildFallback(entityId: string, reason: string): InvestigationResponse {
  const entity = entityById.get(entityId)!;
  const risk = getRisk(entityId);
  const path = getAttackPath(entityId);
  const onPath = path.sequence.some(n => n.id === entityId);
  const swarm = path.swarm?.detected ? path.swarm : null;

  let content: {
    summary: string; confidence: 'low' | 'medium' | 'high'; narrative: NarrativeItem[];
    relationships: SuspiciousRelationshipFinding[]; actions: string[]; limits: string[];
  };

  if (onPath && swarm) {
    // Agent swarm: built from the deterministic classification and the path's own events.
    const relById = new Map(path.steps.map(st => [st.relationship.id, st.relationship]));
    content = {
      summary: `${entity.label} is part of a potential ${swarm.pattern.toLowerCase()} involving ${swarm.agents} agents: `
        + `${swarm.categories.map(c => c.name.toLowerCase()).join(', ')}.`,
      confidence: 'medium',
      narrative: swarm.categories.map(c => ({ text: c.finding, evidenceIds: c.evidenceIds })),
      relationships: swarm.categories.flatMap(c => c.relationshipIds.slice(0, 1).map(id => {
        const r = relById.get(id)!;
        return { source: r.source, target: r.target, reason: `${c.name}: ${r.why ?? r.description}`, evidenceIds: [r.evidenceId] };
      })),
      actions: [
        'Suspend the delegated task and revoke the borrowed credential, pending analyst approval.',
        'Quarantine the poisoned document and search shared drives for the same hidden text.',
        'Review every agent that read the document and every task it delegated in the same window.',
        'Confirm with the destination owner what data was posted, using the tool-call logs.',
        'Tighten tool allowlists so summarise-only agents have no outbound tools.',
      ],
      limits: [
        'All data is synthetic; nothing here is a real threat-intel verdict.',
        'Tool-call logs show what was sent, not whether the destination kept it.',
        'Categories come from fixed rules over this dataset, not from learned agent baselines.',
      ],
    };
  } else if (onPath) {
    // The canned story is about FINANCE-LAPTOP-01; name the entity actually being viewed.
    const summary = entity.id === 'ep-001'
      ? CANNED.summary
      : `${entity.label} sits on a sequence consistent with a phishing-led intrusion of FINANCE-LAPTOP-01: a link click, encoded PowerShell, a dropped DLL, then regular beaconing to a second server.`;
    content = {
      summary, confidence: CANNED.confidence, narrative: CANNED.narrative,
      relationships: CANNED.relationships, actions: CANNED.actions, limits: CANNED.limits,
    };
  } else {
    // Benign: narrate the entity's own events, with no suspicious relationships.
    content = {
      summary: `No suspicious relationships involve ${entity.label} in the dataset. Activity looks routine.`,
      confidence: 'medium',
      narrative: (adjacency.get(entityId) ?? []).map(({ rel }) => ({
        text: eventById.get(rel.evidenceId)!.description,
        evidenceIds: [rel.evidenceId],
      })),
      relationships: [],
      actions: [
        'No escalation needed. Keep routine monitoring.',
        entity.type === 'alert'
          ? 'Confirm the closure reason is recorded on the alert.'
          : 'Re-check if new alerts link to this entity.',
      ],
      limits: ['All data is synthetic.', 'Absence of evidence in this dataset is not proof of absence.'],
    };
  }

  const cited = [...content.narrative.flatMap(n => n.evidenceIds), ...content.relationships.flatMap(r => r.evidenceIds)];

  return {
    entityId,
    summary: content.summary,
    riskScore: risk.score,
    riskLevel: risk.level,
    confidence: content.confidence,
    attackNarrative: content.narrative,
    suspiciousRelationships: content.relationships,
    recommendedActions: content.actions,
    limitations: content.limits,
    meta: {
      source: 'fallback',
      model: getModel(),
      fallbackReason: reason,
      evidenceCheck: evidenceCheck(cited),
      droppedIds: [],
      droppedFindings: 0,
    },
  };
}
