# Threat situation report
Period: last 7 days (2026-12-19 18:14 UTC to 2026-12-26 18:14 UTC)
## Key findings
- **High confidence.** Activity against vpn-gateway is about 80 times its usual level. _(94895 events)_
- **Medium confidence.** Activity against ai-agent is new: nothing comparable in the earlier periods. _(20 events)_
- **Medium confidence.** Activity against my-kubernetes-ingress-nginx-admission-contr is new: nothing comparable in the earlier periods. _(6 events)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(454 attempts; first seen by the fleet 43 days ago)_
- **High confidence.** CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter) is being attempted, a vulnerability CISA lists as exploited in the wild. _(449 attempts; first seen by the fleet 42 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(312 attempts; first seen by the fleet 35 days ago)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(234 attempts; first seen by the fleet 17 days ago)_
- **High confidence.** 10 request patterns were seen for the first time; the most frequent is “GET /api/.env?page=”. _(706 events from 39 addresses)_
- **High confidence.** The largest campaign uses 135 addresses with the same technique set (admin-panel, iot-router). _(296 events)_
- **High confidence.** 4 addresses were confirmed as language-model agents by bait that only such an agent follows. _(each address obeyed a hidden instruction issued to that address only)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 2483275 | 26413 | 9331 | 942 | 4 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events |
|---|---|---|---|---|
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 454 |
| CVE-2026-96652 | `Plex Media Server SSRF via /player/timeline protocol parameter ` | `n/a ` | exploited | 449 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 312 |
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 234 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 167 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 113 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 101 |
| CVE-2019-5418 | Rails Action View file content disclosure (Accept header) | `n/a ` | exploited | 96 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 94 |
| CVE-2026-104935 | Ivanti Connect Secure authentication bypass (X-DSCGI-PATH header) | `n/a ` | exploited | 76 |

## Technologies under attack
| Technology | Events | Change |
|---|---|---|
| credential-attack | 217651 | `1.39x ` |
| ssh | 149232 | `0.99x ` |
| vpn-gateway | 94895 | `79.93x ` |
| telnet | 28679 | `0.7x ` |
| rdp | 27163 | `0.74x ` |
| ssh-shell | 21263 | `0.44x ` |
| smb | 20198 | `0.38x ` |
| ssh-login | 14694 | `0.45x ` |
| shell-recon | 10599 | `0.5x ` |
| mssql | 10140 | `0.21x ` |
| mysql | 10075 | `0.83x ` |
| postgres | 10064 | `0.85x ` |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `GET /api/.env?page= ` | 706 | 39 | high |
| `GET /api/config.json?page= ` | 554 | 34 | high |
| research | 472 | 12 | high |
| `1c79d243d7cc6168f823a29a423fef21 SSH-2.0-Go ` | 402 | 5 | medium |
| `SSH-2.0-OpenSSH_7.2p1 ` | 400 | 202 | high |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_7.2p1 ` | 397 | 200 | high |
| `SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u6 ` | 355 | 170 | high |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u6 ` | 351 | 167 | high |

## Campaigns
| Techniques | Addresses | Events |
|---|---|---|
| admin-panel, iot-router | 135 | 296 |
| llm-endpoint | 101 | 379 |
| env-secrets | 90 | 111 |
| CVE-2025-31324 | 83 | 84 |
| admin-panel, iot-router | 75 | 78 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 602 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 228 |
| `hxxp://www[.]virtualbox[.]org/ ` | 227 |
| `hxxps://modat[.]io/ ` | 165 |
| e374a7ad447d2cf791ecae122894a51ba723901ea132e7fa16cd47c44e4a1769 | 157 |
| f74a8b06db4f8f48f4a19ea5c01bade2a0dfb9290c4ed04a3f1a3eaa298a843d | 157 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 155 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 155 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 155 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 155 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 152 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 152 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 152 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 151 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 151 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Confidence |
|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 169466 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 97084 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 9014 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 3634 | high |
| Initial Access | T1133 | External Remote Services | 118423 | high |
| Initial Access | T1078 | Valid Accounts | 14721 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2353 | high |
| Execution | `T1059.004 ` | Unix Shell | 21639 | high |
| Persistence | `T1053.003 ` | Cron | 2420 | high |
| Persistence | T1098 | Account Manipulation | 150 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 68 | high |
| Persistence | `T1543.002 ` | Systemd Service | 2 | low |
| Stealth | `T1070.004 ` | File Deletion | 3132 | high |
| Stealth | `T1070.003 ` | Clear Command History | 76 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 106 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 217652 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 4013 | high |
| Discovery | T1082 | System Information Discovery | 11887 | high |
| Discovery | T1057 | Process Discovery | 2799 | high |
| Discovery | T1083 | File and Directory Discovery | 483 | high |
| Discovery | T1016 | System Network Configuration Discovery | 152 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 124 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 6923 | high |
| Command and Control | T1090 | Proxy | 4458 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 2404 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _454 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter). _449 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _312 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _234 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _167 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _113 attempts in this period._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _101 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2019-5418 (Rails Action View file content disclosure (Accept header)). _96 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _94 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure authentication bypass (X-DSCGI-PATH header)). _76 attempts in this period, listed by CISA as exploited in the wild._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
