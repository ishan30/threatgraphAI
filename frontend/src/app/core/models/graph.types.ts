export type EntityType = 'ip' | 'domain' | 'endpoint' | 'hash' | 'process' | 'alert';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type RelationshipType =
  | 'COMMUNICATES_WITH' | 'RESOLVES_TO' | 'CONNECTS_TO' | 'EXECUTES_ON'
  | 'CREATES_FILE' | 'ASSOCIATED_WITH' | 'TRIGGERED_ALERT';

export interface Indicators { suspIp?: boolean; suspDomain?: boolean; encodedPs?: boolean; suspHash?: boolean; }

export interface Entity {
  id: string; type: EntityType; label: string; description: string;
  firstSeen: string; lastSeen: string;          // ISO 8601 UTC
  indicators: Indicators;
  severity?: 'low' | 'medium' | 'high';         // alerts only
  fields: Record<string, string>;               // display facts: SHA256, PID, Owner...
  evidenceIds: string[];                        // event ids touching this entity
}

export interface Relationship {
  id: string; source: string; target: string; type: RelationshipType;
  timestamp: string; evidenceId: string; description: string;
  suspicious: boolean; why?: string;            // why: "why it matters" text, suspicious edges only
}

export interface SecurityEvent {
  id: string; timestamp: string; type: string;
  sourceId: string; targetId?: string; description: string;
  fields: Record<string, string | number>;
}

export interface RiskHit { points: number; rule: string; viaEntityId: string; viaLabel: string; hops: number; }
export interface RiskAssessment { score: number; level: RiskLevel; hits: RiskHit[]; }
export interface ScoredEntity extends Entity { risk: RiskAssessment; }

export interface GraphNodeData { id: string; label: string; type: EntityType; riskScore: number; riskLevel: RiskLevel; firstSeen: string; lastSeen: string; }
export interface GraphEdgeData { id: string; source: string; target: string; type: RelationshipType; label: string; suspicious: boolean; evidenceId: string; }
export interface GraphResponse {
  focusId: string; scope: '2hop' | 'full';
  nodes: { data: GraphNodeData }[]; edges: { data: GraphEdgeData }[];
  events: SecurityEvent[];                      // events whose source and target are both in the graph
}

export interface EntityRelationshipView { relationship: Relationship; otherId: string; otherLabel: string; direction: 'out' | 'in'; }
export interface EntityDetailResponse {
  entity: ScoredEntity;
  relationships: EntityRelationshipView[];      // suspicious first, then by time
  alerts: ScoredEntity[];                       // directly linked alert entities
  events: SecurityEvent[];                      // events of its relationships, by time
}

export interface MitreTechnique { id: string; name: string; tactic: string; }  // MITRE ATT&CK Enterprise

export interface AttackPathStep {
  order: number; relationship: Relationship;
  source: GraphNodeData; target: GraphNodeData;
  event: SecurityEvent; why: string;
  mitre: MitreTechnique[];                      // analyst-curated mapping; empty when unmapped
}
export interface AttackPathResponse { entityId: string; found: boolean; sequence: GraphNodeData[]; steps: AttackPathStep[]; }

export interface NarrativeItem { text: string; evidenceIds: string[]; }
export interface SuspiciousRelationshipFinding { source: string; target: string; reason: string; evidenceIds: string[]; }
export interface InvestigationResponse {
  entityId: string;
  summary: string;
  riskScore: number; riskLevel: RiskLevel;      // always copied from the risk engine
  confidence: 'low' | 'medium' | 'high';
  attackNarrative: NarrativeItem[];
  suspiciousRelationships: SuspiciousRelationshipFinding[];
  recommendedActions: string[];
  limitations: string[];
  meta: {
    source: 'live' | 'fallback'; model: string; fallbackReason?: string;
    evidenceCheck: { cited: number; valid: number }; droppedIds: string[];
    droppedFindings: number;                     // narrative items or relationships removed by enforcement
  };
}

export interface ApiError { error: string; message: string; }
