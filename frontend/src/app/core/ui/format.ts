import type { EntityType, RelationshipType, RiskLevel } from '../models/graph.types';

// Shared display helpers. Ported from prototype/index.html (TYPES, ICON, REL, LV, lvVar, fmt).

export const TYPE_META: Record<EntityType, { name: string; shape: string }> = {
  ip: { name: 'IP address', shape: 'ellipse' },
  domain: { name: 'Domain', shape: 'round-diamond' },
  endpoint: { name: 'Endpoint', shape: 'round-rectangle' },
  hash: { name: 'File hash', shape: 'round-pentagon' },
  process: { name: 'Process', shape: 'round-hexagon' },
  alert: { name: 'Alert', shape: 'round-octagon' },
  agent: { name: 'AI agent', shape: 'barrel' },
  tool: { name: 'Agent tool', shape: 'round-tag' },
  credential: { name: 'Credential', shape: 'cut-rectangle' },
  document: { name: 'Document', shape: 'rhomboid' },
};

export const ICON_PATHS: Record<EntityType, string> = {
  ip: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  domain: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
  endpoint: '<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/>',
  hash: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h4"/>',
  process: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M12 15h5"/>',
  alert: '<path d="M12 3l7.5 3v5.5c0 4.6-3.2 8-7.5 9.5-4.3-1.5-7.5-4.9-7.5-9.5V6z"/><path d="M12 8.5v4.5M12 16.2v.3"/>',
  agent: '<rect x="4.5" y="8" width="15" height="11" rx="2.5"/><path d="M12 4v4M9.5 12.5v1M14.5 12.5v1M9.5 16h5M2.5 12.5v2M21.5 12.5v2"/>',
  tool: '<path d="M14.5 6.5a4 4 0 0 0-5.3 5.3L3.5 17.5l3 3 5.7-5.7a4 4 0 0 0 5.3-5.3l-2.6 2.6-2.4-.6-.6-2.4z"/>',
  credential: '<circle cx="8" cy="15" r="4"/><path d="M11 12l8.5-8.5M16 7l3 3M13.5 9.5l2 2"/>',
  document: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 12h6M9 15.5h6M9 19h3"/>',
};

export const REL_LABEL: Record<RelationshipType, string> = {
  COMMUNICATES_WITH: 'communicates with',
  RESOLVES_TO: 'resolves to',
  CONNECTS_TO: 'connects to',
  EXECUTES_ON: 'executes on',
  CREATES_FILE: 'creates file',
  ASSOCIATED_WITH: 'associated with',
  TRIGGERED_ALERT: 'triggered alert',
  READS: 'reads',
  DELEGATES_TO: 'delegates to',
  USES_CREDENTIAL: 'uses credential',
  CALLS_TOOL: 'calls tool',
  SPAWNS: 'spawns',
};

export const LEVEL_LABEL: Record<RiskLevel, string> = {
  low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical',
};

export const LEVEL_VAR: Record<RiskLevel, string> = {
  low: '--low', medium: '--med', high: '--high', critical: '--crit',
};

export const isMono = (t: EntityType) => t === 'ip' || t === 'hash';

/** "27 Nov 08:58:11" in UTC, as in the prototype. */
export function formatTs(ts: string): string {
  const d = new Date(ts);
  return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' })
    + ' ' + d.toISOString().slice(11, 19);
}

/** "08:58:11" in UTC. */
export function timeOnly(ts: string): string {
  return new Date(ts).toISOString().slice(11, 19);
}

export function iconSvg(type: EntityType, color = 'currentColor'): string {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="${color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${ICON_PATHS[type]}</svg>`;
}

/** Icon as a data URI for Cytoscape node backgrounds. */
export function iconDataUri(type: EntityType, color: string): string {
  const svg = iconSvg(type, color).replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
  return 'data:image/svg+xml;utf8,' + encodeURIComponent(svg);
}

/** Resolves a CSS variable to a computed colour string. Needed because Cytoscape cannot read var() or light-dark(). */
export function resolveCssVar(name: string): string {
  const probe = document.createElement('i');
  probe.style.display = 'none';
  probe.style.color = `var(${name})`;
  document.body.appendChild(probe);
  const color = getComputedStyle(probe).color;
  probe.remove();
  return color;
}

export function rgbaOf(rgb: string, alpha: number): string {
  return rgb.replace(/^rgba?\(([^)]+)\)$/, (_m, v: string) => `rgba(${v.split(',').slice(0, 3).join(',')},${alpha})`);
}
