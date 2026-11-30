import type { Entity, Relationship, SecurityEvent } from '../models/graph.types';
import { SWARM_ENTITIES, SWARM_RELATIONSHIPS, SWARM_EVENTS } from './agent-swarm-fixtures';

// Synthetic dataset ported from prototype/index.html. Do not invent records here.
// Counts: 22 entities, 27 relationships, 24 events, plus the agent-swarm scenario
// (agent-swarm-fixtures.ts: 17 entities, 13 relationships, 13 events) appended at the end.

export const ENTITIES: Entity[] = [
  {
    "id": "ip-001",
    "type": "ip",
    "label": "185.220.101.45",
    "description": "External IP on the synthetic watchlist as anonymising relay infrastructure.",
    "firstSeen": "2026-11-27T08:58:11Z",
    "lastSeen": "2026-11-27T09:31:00Z",
    "indicators": {
      "suspIp": true
    },
    "fields": {
      "ASN": "AS0000 (synthetic)",
      "Geo": "Unknown relay"
    },
    "evidenceIds": [
      "ev-12",
      "ev-02",
      "ev-07"
    ]
  },
  {
    "id": "ip-002",
    "type": "ip",
    "label": "45.133.1.20",
    "description": "Staging server behind a look-alike domain; destination of periodic beacon traffic.",
    "firstSeen": "2026-11-27T09:29:03Z",
    "lastSeen": "2026-11-27T09:33:15Z",
    "indicators": {
      "suspIp": true
    },
    "fields": {
      "ASN": "AS0001 (synthetic)"
    },
    "evidenceIds": [
      "ev-13",
      "ev-14"
    ]
  },
  {
    "id": "ip-003",
    "type": "ip",
    "label": "10.20.4.17",
    "description": "Internal DHCP address of FINANCE-LAPTOP-01.",
    "firstSeen": "2026-11-27T08:30:02Z",
    "lastSeen": "2026-11-27T09:40:00Z",
    "indicators": {},
    "fields": {
      "Scope": "Corp LAN, Finance VLAN"
    },
    "evidenceIds": [
      "ev-15"
    ]
  },
  {
    "id": "ip-004",
    "type": "ip",
    "label": "8.8.8.8",
    "description": "Public DNS resolver used routinely by several endpoints.",
    "firstSeen": "2026-11-27T08:31:10Z",
    "lastSeen": "2026-11-27T09:40:00Z",
    "indicators": {},
    "fields": {},
    "evidenceIds": [
      "ev-16",
      "ev-19"
    ]
  },
  {
    "id": "ip-005",
    "type": "ip",
    "label": "20.190.151.7",
    "description": "Identity-provider address behind the corporate SSO domain.",
    "firstSeen": "2026-11-27T08:32:39Z",
    "lastSeen": "2026-11-27T09:40:00Z",
    "indicators": {},
    "fields": {},
    "evidenceIds": [
      "ev-24"
    ]
  },
  {
    "id": "dom-001",
    "type": "domain",
    "label": "msft-update-cdn.example",
    "description": "Look-alike of a vendor update domain, registered three days before this activity.",
    "firstSeen": "2026-11-26T22:10:00Z",
    "lastSeen": "2026-11-27T09:29:03Z",
    "indicators": {
      "suspDomain": true
    },
    "fields": {
      "Registered": "2026-11-24 (synthetic WHOIS)"
    },
    "evidenceIds": [
      "ev-12",
      "ev-13"
    ]
  },
  {
    "id": "dom-002",
    "type": "domain",
    "label": "invoice-portal.example",
    "description": "Link target in a phishing email sent to the finance team.",
    "firstSeen": "2026-11-27T08:58:11Z",
    "lastSeen": "2026-11-27T08:58:12Z",
    "indicators": {
      "suspDomain": true
    },
    "fields": {
      "Registered": "2026-11-25 (synthetic WHOIS)"
    },
    "evidenceIds": [
      "ev-02",
      "ev-01"
    ]
  },
  {
    "id": "dom-003",
    "type": "domain",
    "label": "login.microsoftonline.com",
    "description": "Corporate single sign-on. Routine sign-in traffic.",
    "firstSeen": "2026-11-27T08:32:39Z",
    "lastSeen": "2026-11-27T09:40:00Z",
    "indicators": {},
    "fields": {},
    "evidenceIds": [
      "ev-24",
      "ev-17",
      "ev-18"
    ]
  },
  {
    "id": "dom-004",
    "type": "domain",
    "label": "accounts.google.com",
    "description": "Routine browser sign-in traffic.",
    "firstSeen": "2026-11-27T09:03:20Z",
    "lastSeen": "2026-11-27T09:03:20Z",
    "indicators": {},
    "fields": {},
    "evidenceIds": [
      "ev-21"
    ]
  },
  {
    "id": "ep-001",
    "type": "endpoint",
    "label": "FINANCE-LAPTOP-01",
    "description": "Windows 11 laptop in Finance. Primary user finance.user01.",
    "firstSeen": "2026-11-27T08:30:02Z",
    "lastSeen": "2026-11-27T09:40:00Z",
    "indicators": {},
    "fields": {
      "OS": "Windows 11 23H2",
      "Owner": "finance.user01"
    },
    "evidenceIds": [
      "ev-15",
      "ev-16",
      "ev-17",
      "ev-03",
      "ev-01",
      "ev-05",
      "ev-06",
      "ev-07",
      "ev-10",
      "ev-13",
      "ev-14"
    ]
  },
  {
    "id": "ep-002",
    "type": "endpoint",
    "label": "HR-LAPTOP-02",
    "description": "Windows 11 laptop in HR. Only routine activity observed.",
    "firstSeen": "2026-11-27T08:45:05Z",
    "lastSeen": "2026-11-27T09:40:00Z",
    "indicators": {},
    "fields": {
      "OS": "Windows 11 23H2",
      "Owner": "hr.user04"
    },
    "evidenceIds": [
      "ev-18",
      "ev-19"
    ]
  },
  {
    "id": "ep-003",
    "type": "endpoint",
    "label": "DEV-WS-03",
    "description": "Developer workstation. One low-severity alert, closed as benign.",
    "firstSeen": "2026-11-27T09:02:00Z",
    "lastSeen": "2026-11-27T09:40:00Z",
    "indicators": {},
    "fields": {
      "OS": "Windows 11 23H2",
      "Owner": "dev.user02"
    },
    "evidenceIds": [
      "ev-20",
      "ev-21",
      "ev-23"
    ]
  },
  {
    "id": "hash-001",
    "type": "hash",
    "label": "9f2c1d…e41a",
    "description": "invoice_update.dll, written by PowerShell to a public folder and then loaded by rundll32.",
    "firstSeen": "2026-11-27T09:13:58Z",
    "lastSeen": "2026-11-27T09:21:07Z",
    "indicators": {
      "suspHash": true
    },
    "fields": {
      "SHA256": "9f2c1d7a0b4e83c5d6f1a2b9c8e7d6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1e41a",
      "File": "C:\\Users\\Public\\invoice_update.dll",
      "Size": "404 KB"
    },
    "evidenceIds": [
      "ev-08",
      "ev-09"
    ]
  },
  {
    "id": "hash-002",
    "type": "hash",
    "label": "b71e0a…09cc",
    "description": "svc_cache.bin, written by rundll32 shortly after the DLL loaded.",
    "firstSeen": "2026-11-27T09:24:44Z",
    "lastSeen": "2026-11-27T09:24:44Z",
    "indicators": {
      "suspHash": true
    },
    "fields": {
      "SHA256": "b71e0a3f5c2d9e8b7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d09cc",
      "File": "C:\\ProgramData\\svc_cache.bin",
      "Size": "1.2 MB"
    },
    "evidenceIds": [
      "ev-11"
    ]
  },
  {
    "id": "hash-003",
    "type": "hash",
    "label": "4a8d22…7f30",
    "description": "ChromeSetup.exe, a vendor-signed browser installer.",
    "firstSeen": "2026-11-27T09:05:10Z",
    "lastSeen": "2026-11-27T09:05:10Z",
    "indicators": {},
    "fields": {
      "SHA256": "4a8d22c1e5f7a9b3d6c8e0f2a4b6d8c0e2f4a6b8d0c2e4f6a8b0d2c4e6f87f30",
      "File": "Downloads\\ChromeSetup.exe",
      "Signer": "Vendor-signed (valid)"
    },
    "evidenceIds": [
      "ev-22",
      "ev-23"
    ]
  },
  {
    "id": "proc-001",
    "type": "process",
    "label": "outlook.exe",
    "description": "Mail client running in the finance user’s session.",
    "firstSeen": "2026-11-27T08:41:00Z",
    "lastSeen": "2026-11-27T09:40:00Z",
    "indicators": {},
    "fields": {
      "PID": "4120"
    },
    "evidenceIds": [
      "ev-03",
      "ev-04"
    ]
  },
  {
    "id": "proc-002",
    "type": "process",
    "label": "powershell.exe",
    "description": "Started hidden by outlook.exe with an encoded command line.",
    "firstSeen": "2026-11-27T09:12:40Z",
    "lastSeen": "2026-11-27T09:14:10Z",
    "indicators": {
      "encodedPs": true
    },
    "fields": {
      "PID": "7788",
      "Command line": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi… (truncated, never executed)"
    },
    "evidenceIds": [
      "ev-04",
      "ev-05",
      "ev-08"
    ]
  },
  {
    "id": "proc-003",
    "type": "process",
    "label": "rundll32.exe",
    "description": "Loaded the DLL that PowerShell wrote.",
    "firstSeen": "2026-11-27T09:21:07Z",
    "lastSeen": "2026-11-27T09:35:00Z",
    "indicators": {},
    "fields": {
      "PID": "8124"
    },
    "evidenceIds": [
      "ev-09",
      "ev-10",
      "ev-11"
    ]
  },
  {
    "id": "proc-004",
    "type": "process",
    "label": "chrome.exe",
    "description": "Browser on the developer workstation.",
    "firstSeen": "2026-11-27T09:02:00Z",
    "lastSeen": "2026-11-27T09:40:00Z",
    "indicators": {},
    "fields": {
      "PID": "2290"
    },
    "evidenceIds": [
      "ev-20",
      "ev-22"
    ]
  },
  {
    "id": "alert-001",
    "type": "alert",
    "label": "ALERT-2026-001",
    "description": "Encoded PowerShell command line.",
    "firstSeen": "2026-11-27T09:12:52Z",
    "lastSeen": "2026-11-27T09:12:52Z",
    "indicators": {},
    "severity": "high",
    "fields": {
      "Rule": "PS-ENC-004",
      "Severity": "High",
      "Status": "Open"
    },
    "evidenceIds": [
      "ev-06"
    ]
  },
  {
    "id": "alert-002",
    "type": "alert",
    "label": "ALERT-2026-002",
    "description": "Periodic outbound beacon to a rare destination.",
    "firstSeen": "2026-11-27T09:33:15Z",
    "lastSeen": "2026-11-27T09:33:15Z",
    "indicators": {},
    "severity": "high",
    "fields": {
      "Rule": "NET-BCN-011",
      "Severity": "High",
      "Status": "Open"
    },
    "evidenceIds": [
      "ev-14"
    ]
  },
  {
    "id": "alert-003",
    "type": "alert",
    "label": "ALERT-2026-003",
    "description": "Unsigned installer downloaded. Closed as a false positive because the file is vendor-signed.",
    "firstSeen": "2026-11-27T09:05:30Z",
    "lastSeen": "2026-11-27T09:05:30Z",
    "indicators": {},
    "severity": "low",
    "fields": {
      "Rule": "FILE-DL-002",
      "Severity": "Low",
      "Status": "Closed (benign)"
    },
    "evidenceIds": [
      "ev-23"
    ]
  }
];

export const RELATIONSHIPS: Relationship[] = [
  {
    "id": "r01",
    "source": "ep-001",
    "target": "dom-002",
    "type": "CONNECTS_TO",
    "timestamp": "2026-11-27T08:58:12Z",
    "evidenceId": "ev-01",
    "description": "HTTPS GET to invoice-portal.example/view?id=88231 by finance.user01, referred by Outlook.",
    "suspicious": true,
    "why": "First contact: the user reached the phishing lure domain."
  },
  {
    "id": "r02",
    "source": "dom-002",
    "target": "ip-001",
    "type": "RESOLVES_TO",
    "timestamp": "2026-11-27T08:58:11Z",
    "evidenceId": "ev-02",
    "description": "DNS answer: invoice-portal.example → 185.220.101.45 (TTL 60).",
    "suspicious": true,
    "why": "The lure domain points at watchlisted infrastructure, tying the email to the attacker’s server."
  },
  {
    "id": "r03",
    "source": "proc-001",
    "target": "ep-001",
    "type": "EXECUTES_ON",
    "timestamp": "2026-11-27T08:41:00Z",
    "evidenceId": "ev-03",
    "description": "outlook.exe running in the session of finance.user01.",
    "suspicious": false
  },
  {
    "id": "r04",
    "source": "proc-001",
    "target": "proc-002",
    "type": "ASSOCIATED_WITH",
    "timestamp": "2026-11-27T09:12:40Z",
    "evidenceId": "ev-04",
    "description": "outlook.exe (PID 4120) spawned powershell.exe (PID 7788).",
    "suspicious": true,
    "why": "Mail clients rarely launch PowerShell; this is a common first-execution pattern."
  },
  {
    "id": "r05",
    "source": "proc-002",
    "target": "ep-001",
    "type": "EXECUTES_ON",
    "timestamp": "2026-11-27T09:12:40Z",
    "evidenceId": "ev-05",
    "description": "powershell.exe started with a hidden window and an encoded command (-nop -w hidden -enc …).",
    "suspicious": true,
    "why": "A hidden window plus an encoded command conceals what the script does."
  },
  {
    "id": "r06",
    "source": "ep-001",
    "target": "alert-001",
    "type": "TRIGGERED_ALERT",
    "timestamp": "2026-11-27T09:12:52Z",
    "evidenceId": "ev-06",
    "description": "Detection “Encoded PowerShell command line” fired on FINANCE-LAPTOP-01.",
    "suspicious": true,
    "why": "An independent detection fired on the same activity."
  },
  {
    "id": "r07",
    "source": "ep-001",
    "target": "ip-001",
    "type": "CONNECTS_TO",
    "timestamp": "2026-11-27T09:13:30Z",
    "evidenceId": "ev-07",
    "description": "Outbound TCP 443 to 185.220.101.45; 412 KB received in one session.",
    "suspicious": true,
    "why": "A download from the same IP the phishing domain resolved to."
  },
  {
    "id": "r08",
    "source": "proc-002",
    "target": "hash-001",
    "type": "CREATES_FILE",
    "timestamp": "2026-11-27T09:13:58Z",
    "evidenceId": "ev-08",
    "description": "powershell.exe wrote C:\\Users\\Public\\invoice_update.dll.",
    "suspicious": true,
    "why": "A DLL written to a world-writable folder seconds after the download."
  },
  {
    "id": "r09",
    "source": "proc-003",
    "target": "hash-001",
    "type": "ASSOCIATED_WITH",
    "timestamp": "2026-11-27T09:21:07Z",
    "evidenceId": "ev-09",
    "description": "rundll32.exe loaded invoice_update.dll (export DllRegisterServer).",
    "suspicious": true,
    "why": "Loading a freshly written DLL through rundll32 is a common way to run a payload."
  },
  {
    "id": "r10",
    "source": "proc-003",
    "target": "ep-001",
    "type": "EXECUTES_ON",
    "timestamp": "2026-11-27T09:21:07Z",
    "evidenceId": "ev-10",
    "description": "rundll32.exe started on FINANCE-LAPTOP-01 as finance.user01.",
    "suspicious": true,
    "why": "Second-stage execution on the same host."
  },
  {
    "id": "r11",
    "source": "proc-003",
    "target": "hash-002",
    "type": "CREATES_FILE",
    "timestamp": "2026-11-27T09:24:44Z",
    "evidenceId": "ev-11",
    "description": "rundll32.exe wrote C:\\ProgramData\\svc_cache.bin.",
    "suspicious": true,
    "why": "A new file written by the loaded DLL suggests a staged payload."
  },
  {
    "id": "r12",
    "source": "ip-001",
    "target": "dom-001",
    "type": "COMMUNICATES_WITH",
    "timestamp": "2026-11-26T22:10:00Z",
    "evidenceId": "ev-12",
    "description": "Synthetic intel: 185.220.101.45 seen serving msft-update-cdn.example (one observation).",
    "suspicious": true,
    "why": "Links the first IP to a second, look-alike domain."
  },
  {
    "id": "r13",
    "source": "dom-001",
    "target": "ip-002",
    "type": "RESOLVES_TO",
    "timestamp": "2026-11-27T09:29:03Z",
    "evidenceId": "ev-13",
    "description": "FINANCE-LAPTOP-01 resolved msft-update-cdn.example → 45.133.1.20.",
    "suspicious": true,
    "why": "Reveals the second-stage server."
  },
  {
    "id": "r14",
    "source": "ep-001",
    "target": "alert-002",
    "type": "TRIGGERED_ALERT",
    "timestamp": "2026-11-27T09:33:15Z",
    "evidenceId": "ev-14",
    "description": "9 connections to 45.133.1.20:443 at about 60-second intervals; “Periodic beacon” detection fired.",
    "suspicious": true,
    "why": "Regular-interval traffic is typical of command-and-control beaconing."
  },
  {
    "id": "r15",
    "source": "alert-002",
    "target": "ip-002",
    "type": "ASSOCIATED_WITH",
    "timestamp": "2026-11-27T09:33:15Z",
    "evidenceId": "ev-14",
    "description": "9 connections to 45.133.1.20:443 at about 60-second intervals; “Periodic beacon” detection fired.",
    "suspicious": true,
    "why": "The beacon alert names this IP as the destination."
  },
  {
    "id": "r16",
    "source": "ip-003",
    "target": "ep-001",
    "type": "ASSOCIATED_WITH",
    "timestamp": "2026-11-27T08:30:02Z",
    "evidenceId": "ev-15",
    "description": "DHCP lease 10.20.4.17 assigned to FINANCE-LAPTOP-01.",
    "suspicious": false
  },
  {
    "id": "r17",
    "source": "ep-001",
    "target": "ip-004",
    "type": "CONNECTS_TO",
    "timestamp": "2026-11-27T08:31:10Z",
    "evidenceId": "ev-16",
    "description": "Routine DNS queries to 8.8.8.8 (212 today).",
    "suspicious": false
  },
  {
    "id": "r18",
    "source": "ep-001",
    "target": "dom-003",
    "type": "CONNECTS_TO",
    "timestamp": "2026-11-27T08:32:40Z",
    "evidenceId": "ev-17",
    "description": "SSO sign-in for finance.user01 succeeded with MFA.",
    "suspicious": false
  },
  {
    "id": "r19",
    "source": "dom-003",
    "target": "ip-005",
    "type": "RESOLVES_TO",
    "timestamp": "2026-11-27T08:32:39Z",
    "evidenceId": "ev-24",
    "description": "DNS answer: login.microsoftonline.com → 20.190.151.7.",
    "suspicious": false
  },
  {
    "id": "r20",
    "source": "ep-002",
    "target": "dom-003",
    "type": "CONNECTS_TO",
    "timestamp": "2026-11-27T08:45:05Z",
    "evidenceId": "ev-18",
    "description": "SSO sign-in for hr.user04 succeeded with MFA.",
    "suspicious": false
  },
  {
    "id": "r21",
    "source": "ep-002",
    "target": "ip-004",
    "type": "CONNECTS_TO",
    "timestamp": "2026-11-27T08:45:12Z",
    "evidenceId": "ev-19",
    "description": "Routine DNS queries to 8.8.8.8.",
    "suspicious": false
  },
  {
    "id": "r22",
    "source": "proc-004",
    "target": "ep-003",
    "type": "EXECUTES_ON",
    "timestamp": "2026-11-27T09:02:00Z",
    "evidenceId": "ev-20",
    "description": "chrome.exe running for dev.user02.",
    "suspicious": false
  },
  {
    "id": "r23",
    "source": "ep-003",
    "target": "dom-004",
    "type": "CONNECTS_TO",
    "timestamp": "2026-11-27T09:03:20Z",
    "evidenceId": "ev-21",
    "description": "Browser sign-in to accounts.google.com.",
    "suspicious": false
  },
  {
    "id": "r24",
    "source": "proc-004",
    "target": "hash-003",
    "type": "CREATES_FILE",
    "timestamp": "2026-11-27T09:05:10Z",
    "evidenceId": "ev-22",
    "description": "chrome.exe downloaded ChromeSetup.exe to Downloads.",
    "suspicious": false
  },
  {
    "id": "r25",
    "source": "ep-003",
    "target": "alert-003",
    "type": "TRIGGERED_ALERT",
    "timestamp": "2026-11-27T09:05:30Z",
    "evidenceId": "ev-23",
    "description": "“Unsigned installer downloaded” fired; analyst closed it as a false positive (file is vendor-signed).",
    "suspicious": false
  },
  {
    "id": "r26",
    "source": "alert-003",
    "target": "hash-003",
    "type": "ASSOCIATED_WITH",
    "timestamp": "2026-11-27T09:05:30Z",
    "evidenceId": "ev-23",
    "description": "“Unsigned installer downloaded” fired; analyst closed it as a false positive (file is vendor-signed).",
    "suspicious": false
  },
  {
    "id": "r27",
    "source": "ep-001",
    "target": "dom-001",
    "type": "CONNECTS_TO",
    "timestamp": "2026-11-27T09:29:03Z",
    "evidenceId": "ev-13",
    "description": "FINANCE-LAPTOP-01 resolved msft-update-cdn.example → 45.133.1.20.",
    "suspicious": true,
    "why": "The host looked up the look-alike domain."
  }
];

export const EVENTS: SecurityEvent[] = [
  {
    "id": "ev-01",
    "timestamp": "2026-11-27T08:58:12Z",
    "type": "proxy_http",
    "sourceId": "ep-001",
    "targetId": "dom-002",
    "description": "HTTPS GET to invoice-portal.example/view?id=88231 by finance.user01, referred by Outlook.",
    "fields": {
      "status": 200,
      "bytes_in": "38 KB"
    }
  },
  {
    "id": "ev-02",
    "timestamp": "2026-11-27T08:58:11Z",
    "type": "dns_answer",
    "sourceId": "dom-002",
    "targetId": "ip-001",
    "description": "DNS answer: invoice-portal.example → 185.220.101.45 (TTL 60).",
    "fields": {
      "resolver": "8.8.8.8"
    }
  },
  {
    "id": "ev-03",
    "timestamp": "2026-11-27T08:41:00Z",
    "type": "process_running",
    "sourceId": "proc-001",
    "targetId": "ep-001",
    "description": "outlook.exe running in the session of finance.user01.",
    "fields": {
      "pid": 4120
    }
  },
  {
    "id": "ev-04",
    "timestamp": "2026-11-27T09:12:40Z",
    "type": "process_create",
    "sourceId": "proc-001",
    "targetId": "proc-002",
    "description": "outlook.exe (PID 4120) spawned powershell.exe (PID 7788).",
    "fields": {
      "parent_pid": 4120,
      "pid": 7788
    }
  },
  {
    "id": "ev-05",
    "timestamp": "2026-11-27T09:12:40Z",
    "type": "process_cmdline",
    "sourceId": "proc-002",
    "targetId": "ep-001",
    "description": "powershell.exe started with a hidden window and an encoded command (-nop -w hidden -enc …).",
    "fields": {
      "integrity": "medium"
    }
  },
  {
    "id": "ev-06",
    "timestamp": "2026-11-27T09:12:52Z",
    "type": "alert",
    "sourceId": "ep-001",
    "targetId": "alert-001",
    "description": "Detection “Encoded PowerShell command line” fired on FINANCE-LAPTOP-01.",
    "fields": {
      "rule": "PS-ENC-004"
    }
  },
  {
    "id": "ev-07",
    "timestamp": "2026-11-27T09:13:30Z",
    "type": "firewall_conn",
    "sourceId": "ep-001",
    "targetId": "ip-001",
    "description": "Outbound TCP 443 to 185.220.101.45; 412 KB received in one session.",
    "fields": {
      "port": 443
    }
  },
  {
    "id": "ev-08",
    "timestamp": "2026-11-27T09:13:58Z",
    "type": "file_create",
    "sourceId": "proc-002",
    "targetId": "hash-001",
    "description": "powershell.exe wrote C:\\Users\\Public\\invoice_update.dll.",
    "fields": {
      "size": "404 KB"
    }
  },
  {
    "id": "ev-09",
    "timestamp": "2026-11-27T09:21:07Z",
    "type": "image_load",
    "sourceId": "proc-003",
    "targetId": "hash-001",
    "description": "rundll32.exe loaded invoice_update.dll (export DllRegisterServer).",
    "fields": {}
  },
  {
    "id": "ev-10",
    "timestamp": "2026-11-27T09:21:07Z",
    "type": "process_create",
    "sourceId": "proc-003",
    "targetId": "ep-001",
    "description": "rundll32.exe started on FINANCE-LAPTOP-01 as finance.user01.",
    "fields": {
      "pid": 8124
    }
  },
  {
    "id": "ev-11",
    "timestamp": "2026-11-27T09:24:44Z",
    "type": "file_create",
    "sourceId": "proc-003",
    "targetId": "hash-002",
    "description": "rundll32.exe wrote C:\\ProgramData\\svc_cache.bin.",
    "fields": {
      "size": "1.2 MB"
    }
  },
  {
    "id": "ev-12",
    "timestamp": "2026-11-26T22:10:00Z",
    "type": "passive_dns",
    "sourceId": "ip-001",
    "targetId": "dom-001",
    "description": "Synthetic intel: 185.220.101.45 seen serving msft-update-cdn.example (one observation).",
    "fields": {}
  },
  {
    "id": "ev-13",
    "timestamp": "2026-11-27T09:29:03Z",
    "type": "dns_answer",
    "sourceId": "ep-001",
    "targetId": "dom-001",
    "description": "FINANCE-LAPTOP-01 resolved msft-update-cdn.example → 45.133.1.20.",
    "fields": {}
  },
  {
    "id": "ev-14",
    "timestamp": "2026-11-27T09:33:15Z",
    "type": "alert",
    "sourceId": "ep-001",
    "targetId": "alert-002",
    "description": "9 connections to 45.133.1.20:443 at about 60-second intervals; “Periodic beacon” detection fired.",
    "fields": {
      "count": 9
    }
  },
  {
    "id": "ev-15",
    "timestamp": "2026-11-27T08:30:02Z",
    "type": "dhcp",
    "sourceId": "ip-003",
    "targetId": "ep-001",
    "description": "DHCP lease 10.20.4.17 assigned to FINANCE-LAPTOP-01.",
    "fields": {}
  },
  {
    "id": "ev-16",
    "timestamp": "2026-11-27T08:31:10Z",
    "type": "dns_query",
    "sourceId": "ep-001",
    "targetId": "ip-004",
    "description": "Routine DNS queries to 8.8.8.8 (212 today).",
    "fields": {}
  },
  {
    "id": "ev-17",
    "timestamp": "2026-11-27T08:32:40Z",
    "type": "sso_signin",
    "sourceId": "ep-001",
    "targetId": "dom-003",
    "description": "SSO sign-in for finance.user01 succeeded with MFA.",
    "fields": {}
  },
  {
    "id": "ev-18",
    "timestamp": "2026-11-27T08:45:05Z",
    "type": "sso_signin",
    "sourceId": "ep-002",
    "targetId": "dom-003",
    "description": "SSO sign-in for hr.user04 succeeded with MFA.",
    "fields": {}
  },
  {
    "id": "ev-19",
    "timestamp": "2026-11-27T08:45:12Z",
    "type": "dns_query",
    "sourceId": "ep-002",
    "targetId": "ip-004",
    "description": "Routine DNS queries to 8.8.8.8.",
    "fields": {}
  },
  {
    "id": "ev-20",
    "timestamp": "2026-11-27T09:02:00Z",
    "type": "process_running",
    "sourceId": "proc-004",
    "targetId": "ep-003",
    "description": "chrome.exe running for dev.user02.",
    "fields": {}
  },
  {
    "id": "ev-21",
    "timestamp": "2026-11-27T09:03:20Z",
    "type": "proxy_http",
    "sourceId": "ep-003",
    "targetId": "dom-004",
    "description": "Browser sign-in to accounts.google.com.",
    "fields": {}
  },
  {
    "id": "ev-22",
    "timestamp": "2026-11-27T09:05:10Z",
    "type": "file_create",
    "sourceId": "proc-004",
    "targetId": "hash-003",
    "description": "chrome.exe downloaded ChromeSetup.exe to Downloads.",
    "fields": {}
  },
  {
    "id": "ev-23",
    "timestamp": "2026-11-27T09:05:30Z",
    "type": "alert",
    "sourceId": "ep-003",
    "targetId": "alert-003",
    "description": "“Unsigned installer downloaded” fired; analyst closed it as a false positive (file is vendor-signed).",
    "fields": {}
  },
  {
    "id": "ev-24",
    "timestamp": "2026-11-27T08:32:39Z",
    "type": "dns_answer",
    "sourceId": "dom-003",
    "targetId": "ip-005",
    "description": "DNS answer: login.microsoftonline.com → 20.190.151.7.",
    "fields": {}
  }
];

// Agent-swarm scenario (see agent-swarm-fixtures.ts).
ENTITIES.push(...SWARM_ENTITIES);
RELATIONSHIPS.push(...SWARM_RELATIONSHIPS);
EVENTS.push(...SWARM_EVENTS);
