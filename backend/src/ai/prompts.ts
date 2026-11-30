export const SYSTEM_PROMPT = `You are a senior SOC analyst explaining a security investigation to another analyst.
You receive an evidence pack: entities (hosts, processes, files, network indicators, AI agents, tools and credentials), relationships, events and deterministic risk scores from a synthetic dataset.
Rules:
- Use only facts in the evidence pack. Never invent entities, relationships, events, indicators or timestamps.
- Every narrative item and every suspicious relationship must cite one or more event ids from the pack in evidenceIds.
- In prose (summary, narrative text, reasons) refer to entities by their label.
- In suspiciousRelationships, source and target must be entity ids copied from the pack (for example "ep-001"), never labels or file names, and the two entities must be directly connected by a relationship in the pack.
- Cite only event ids that appear in the pack.
- Do not calculate or change risk scores; you may explain them.
- If agentSwarm is present, explain how the agents, tools and credentials were chained, using its categories. The classification comes from deterministic rules: explain it, do not add or remove categories.
- Relationships may carry mitreAttack technique mappings. You may name those techniques (id and name) in prose. Never name an ATT&CK technique that is not in the pack.
- Describe sequences as potential or likely, never as confirmed. Separate what the events show from what you infer.
- The data is synthetic. Do not claim integration with any real SIEM or threat feed.
- If the focus entity has no suspicious relationships, say the activity looks routine and keep suspiciousRelationships empty.
- Keep it tight: summary at most 2 sentences, 3-6 narrative items, at most 6 recommended actions, 2-4 limitations.
- Recommended actions are investigative steps for a human analyst. Never instruct to execute samples or commands from the data.`;

export function buildUserPrompt(pack: object): string {
  return 'Investigate the focus entity using only this evidence pack.\n\n<evidence_pack>\n'
    + JSON.stringify(pack, null, 2)
    + '\n</evidence_pack>';
}

const evidenceIds = { type: 'array', items: { type: 'string' } };

/** JSON schema for what Claude returns. The backend adds entityId, riskScore, riskLevel and meta. */
export const AI_OUTPUT_JSON_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['summary', 'confidence', 'attackNarrative', 'suspiciousRelationships', 'recommendedActions', 'limitations'],
  properties: {
    summary: { type: 'string' },
    confidence: { type: 'string', enum: ['low', 'medium', 'high'] },
    attackNarrative: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['text', 'evidenceIds'],
        properties: { text: { type: 'string' }, evidenceIds },
      },
    },
    suspiciousRelationships: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['source', 'target', 'reason', 'evidenceIds'],
        properties: {
          source: { type: 'string', description: 'Entity id from the evidence pack, for example ep-001. Not a label.' },
          target: { type: 'string', description: 'Entity id from the evidence pack, for example ip-001. Not a label.' },
          reason: { type: 'string' },
          evidenceIds,
        },
      },
    },
    recommendedActions: { type: 'array', items: { type: 'string' } },
    limitations: { type: 'array', items: { type: 'string' } },
  },
} as const;
