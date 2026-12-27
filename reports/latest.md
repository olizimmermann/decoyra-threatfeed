# Threat situation report
Period: last 7 days (2026-12-20 16:20 UTC to 2026-12-27 16:20 UTC)
## Key findings
- **High confidence.** Activity against vpn-gateway is about 95 times its usual level. _(110194 events)_
- **Medium confidence.** Activity against ai-agent is new: nothing comparable in the earlier periods. _(20 events)_
- **Medium confidence.** Activity against my-kubernetes-ingress-nginx-admission-contr is new: nothing comparable in the earlier periods. _(18 events)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(533 attempts; first seen by the fleet 44 days ago)_
- **High confidence.** CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter) is being attempted, a vulnerability CISA lists as exploited in the wild. _(422 attempts; first seen by the fleet 43 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(335 attempts; first seen by the fleet 36 days ago)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(233 attempts; first seen by the fleet 18 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “1c79d243d7cc6168f823a29a423fef21 SSH-2.0-Go”. _(402 events from 5 addresses)_
- **High confidence.** The largest campaign uses 105 addresses with the same technique set (llm-endpoint). _(766 events)_
- **High confidence.** 4 addresses were confirmed as language-model agents by bait that only such an agent follows. _(each address obeyed a hidden instruction issued to that address only)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 3874053 | 26233 | 14616 | 1204 | 4 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events |
|---|---|---|---|---|
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 533 |
| CVE-2026-96652 | `Plex Media Server SSRF via /player/timeline protocol parameter ` | `n/a ` | exploited | 422 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 335 |
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 233 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 220 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 116 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 107 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 90 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 89 |
| CVE-2026-104935 | Ivanti Connect Secure authentication bypass (X-DSCGI-PATH header) | `n/a ` | exploited | 76 |

## Technologies under attack
| Technology | Events | Change |
|---|---|---|
| credential-attack | 253405 | `1.65x ` |
| ssh | 176964 | `1.19x ` |
| vpn-gateway | 110194 | `94.83x ` |
| telnet | 31239 | `0.77x ` |
| rdp | 28832 | `0.79x ` |
| ssh-shell | 24019 | `0.5x ` |
| smb | 20629 | `0.4x ` |
| ssh-login | 17086 | `0.54x ` |
| shell-recon | 12938 | `0.62x ` |
| postgres | 11969 | `1.02x ` |
| mssql | 11063 | `0.24x ` |
| mysql | 10834 | `0.9x ` |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `1c79d243d7cc6168f823a29a423fef21 SSH-2.0-Go ` | 402 | 5 | medium |
| `shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download ` | 328 | 7 | medium |
| ssh neko | 179 | 11 | medium |
| `GET /api/runtime-config.json?page= ` | 151 | 8 | medium |
| `GET /api/.git/config?page= ` | 140 | 7 | medium |
| `GET /api/appsettings.json?page= ` | 138 | 7 | medium |
| ssh nokia | 134 | 27 | high |
| sh -s | 112 | 5 | medium |

## Campaigns
| Techniques | Addresses | Events |
|---|---|---|
| llm-endpoint | 105 | 766 |
| admin-panel, iot-router | 88 | 216 |
| env-secrets | 83 | 110 |
| CVE-2025-31324 | 81 | 82 |
| admin-panel, iot-router | 70 | 81 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 605 |
| `hxxp://www[.]virtualbox[.]org/ ` | 236 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 228 |
| `hxxps://modat[.]io/ ` | 170 |
| e374a7ad447d2cf791ecae122894a51ba723901ea132e7fa16cd47c44e4a1769 | 157 |
| f74a8b06db4f8f48f4a19ea5c01bade2a0dfb9290c4ed04a3f1a3eaa298a843d | 157 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 155 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 155 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 155 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 155 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 152 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 152 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 152 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 151 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 151 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Confidence |
|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 199305 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 111574 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 9714 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 4029 | high |
| Initial Access | T1133 | External Remote Services | 139583 | high |
| Initial Access | T1078 | Valid Accounts | 17097 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2508 | high |
| Execution | `T1059.004 ` | Unix Shell | 24518 | high |
| Persistence | `T1053.003 ` | Cron | 2914 | high |
| Persistence | T1098 | Account Manipulation | 161 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 91 | high |
| Persistence | `T1543.002 ` | Systemd Service | 2 | low |
| Stealth | `T1070.004 ` | File Deletion | 3730 | high |
| Stealth | `T1070.003 ` | Clear Command History | 93 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 131 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 253407 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 4196 | high |
| Discovery | T1082 | System Information Discovery | 14387 | high |
| Discovery | T1057 | Process Discovery | 3346 | high |
| Discovery | T1083 | File and Directory Discovery | 528 | high |
| Discovery | T1016 | System Network Configuration Discovery | 179 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 135 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 8093 | high |
| Command and Control | T1090 | Proxy | 5069 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 2887 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _533 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter). _422 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _335 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _233 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _220 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _116 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _107 attempts in this period._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _90 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _89 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure authentication bypass (X-DSCGI-PATH header)). _76 attempts in this period, listed by CISA as exploited in the wild._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
