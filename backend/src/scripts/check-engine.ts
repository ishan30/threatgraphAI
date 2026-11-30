import { ENTITIES } from '../data/threat-fixtures';
import { getRisk } from '../services/risk.service';
import { getAttackPath } from '../services/graph.service';
import type { RiskLevel } from '../models/graph.types';

// Prints the engine's output for the acceptance checks in prompts/02.
const totals: Record<RiskLevel, number> = { low: 0, medium: 0, high: 0, critical: 0 };

for (const e of ENTITIES) {
  const r = getRisk(e.id);
  totals[r.level]++;
  console.log(`${e.label} ${r.score} ${r.level}`);
}
console.log(`totals critical ${totals.critical}, high ${totals.high}, medium ${totals.medium}, low ${totals.low}`);

const path = getAttackPath('ep-001');
console.log(`steps=${path.steps.length}`);
console.log(path.sequence.map(n => n.label).join(' > '));
for (const s of path.steps) console.log(`  ${s.order} ${s.relationship.id} ${s.mitre.map(t => t.id).join(', ') || '(unmapped)'}`);

console.log(`found=${getAttackPath('ep-003').found}`);
