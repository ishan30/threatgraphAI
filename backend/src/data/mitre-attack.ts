import type { MitreTechnique } from '../models/graph.types';

// Analyst-curated MITRE ATT&CK (Enterprise) mapping for the suspicious relationships in
// threat-fixtures.ts. Kept separate from the fixtures: it is an interpretation of the
// evidence, not evidence. Only map a relationship when the event clearly shows the technique.

const T = {
  phishLink:   { id: 'T1566.002', name: 'Phishing: Spearphishing Link', tactic: 'Initial Access' },
  userLink:    { id: 'T1204.001', name: 'User Execution: Malicious Link', tactic: 'Execution' },
  domains:     { id: 'T1583.001', name: 'Acquire Infrastructure: Domains', tactic: 'Resource Development' },
  powershell:  { id: 'T1059.001', name: 'Command and Scripting Interpreter: PowerShell', tactic: 'Execution' },
  cmdObfusc:   { id: 'T1027.010', name: 'Obfuscated Files or Information: Command Obfuscation', tactic: 'Defense Evasion' },
  hiddenWin:   { id: 'T1564.003', name: 'Hide Artifacts: Hidden Window', tactic: 'Defense Evasion' },
  toolXfer:    { id: 'T1105', name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
  rundll32:    { id: 'T1218.011', name: 'System Binary Proxy Execution: Rundll32', tactic: 'Defense Evasion' },
  webC2:       { id: 'T1071.001', name: 'Application Layer Protocol: Web Protocols', tactic: 'Command and Control' },
} satisfies Record<string, MitreTechnique>;

export const MITRE_BY_RELATIONSHIP: Record<string, MitreTechnique[]> = {
  r01: [T.phishLink, T.userLink],          // Outlook-referred visit to the lure domain
  r02: [T.domains],                        // lure domain on watchlisted infrastructure
  r04: [T.powershell],                     // outlook.exe spawned powershell.exe
  r05: [T.powershell, T.cmdObfusc, T.hiddenWin], // -nop -w hidden -enc
  r06: [T.cmdObfusc],                      // "Encoded PowerShell command line" detection
  r07: [T.toolXfer],                       // 412 KB received from the lure IP
  r08: [T.toolXfer],                       // powershell.exe wrote invoice_update.dll
  r09: [T.rundll32],                       // rundll32.exe loaded the DLL
  r10: [T.rundll32],                       // rundll32.exe started on the host
  // r11 (rundll32 wrote svc_cache.bin) is left unmapped: the event does not show which technique.
  r12: [T.domains],                        // look-alike domain on the same infrastructure
  r13: [T.webC2],                          // second-stage server resolved
  r14: [T.webC2],                          // 60-second HTTPS beacon detection
  r15: [T.webC2],                          // beacon alert names the C2 IP
  r27: [T.webC2],                          // host looked up the look-alike C2 domain
};

export function mitreFor(relationshipId: string): MitreTechnique[] {
  return MITRE_BY_RELATIONSHIP[relationshipId] ?? [];
}
