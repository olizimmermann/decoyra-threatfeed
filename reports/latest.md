# Threat situation report
Period: last 7 days (2026-12-16 17:27 UTC to 2026-12-23 17:27 UTC)
## Key findings
- **High confidence.** Activity against vpn-gateway is about 30 times its usual level. _(38193 events)_
- **Medium confidence.** Activity against ai-agent is new: nothing comparable in the earlier periods. _(17 events)_
- **High confidence.** CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter) is being attempted, a vulnerability CISA lists as exploited in the wild. _(468 attempts; first seen by the fleet 39 days ago)_
- **Medium confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(365 attempts; first seen by the fleet 14 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(274 attempts; first seen by the fleet 40 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(162 attempts; first seen by the fleet 32 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} (X11; Linux x86\_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c”. _(2010 events from 8 addresses)_
- **High confidence.** The largest campaign uses 403 addresses with the same technique set (admin-panel, iot-router). _(1067 events)_
- **High confidence.** 3 addresses were confirmed as language-model agents by bait that only such an agent follows. _(each address obeyed a hidden instruction issued to that address only)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 1655421 | 21919 | 5420 | 560 | 3 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events |
|---|---|---|---|---|
| CVE-2026-96652 | `Plex Media Server SSRF via /player/timeline protocol parameter ` | `n/a ` | exploited | 468 |
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 365 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 274 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 162 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 98 |
| CVE-2019-5418 | Rails Action View file content disclosure (Accept header) | `n/a ` | exploited | 96 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 73 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 66 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 46 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 42 |

## Technologies under attack
| Technology | Events | Change |
|---|---|---|
| credential-attack | 91775 | `0.55x ` |
| ssh | 60271 | `0.37x ` |
| vpn-gateway | 38205 | `29.64x ` |
| rdp | 22603 | `0.58x ` |
| telnet | 21648 | `0.5x ` |
| smb | 16843 | `0.3x ` |
| ssh-shell | 14821 | `0.28x ` |
| ssh-login | 9453 | `0.27x ` |
| postgres | 8253 | `0.67x ` |
| mssql | 7326 | `0.14x ` |
| redis | 7316 | `0.35x ` |
| mysql | 7064 | `0.55x ` |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} (X11; Linux x86_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c ` | 2010 | 8 | medium |
| `GET /api/.env?page= ` | 502 | 28 | high |
| `1c79d243d7cc6168f823a29a423fef21 SSH-2.0-Go ` | 402 | 5 | medium |
| `GET /api/config.json?page= ` | 355 | 23 | high |
| research | 300 | 11 | high |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.1 ` | 270 | 113 | high |
| `SSH-2.0-OpenSSH_8.9p1 ` | 204 | 44 | high |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_8.9p1 ` | 202 | 43 | high |

## Campaigns
| Techniques | Addresses | Events |
|---|---|---|
| admin-panel, iot-router | 403 | 1067 |
| llm-endpoint | 67 | 195 |
| CVE-2025-31324 | 62 | 63 |
| env-secrets | 57 | 68 |
| admin-panel, iot-router | 56 | 56 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 595 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 223 |
| `hxxp://www[.]virtualbox[.]org/ ` | 193 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 154 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 154 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 154 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 154 |
| `hxxps://modat[.]io/ ` | 153 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 151 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 151 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 150 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 150 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 150 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 149 |
| e374a7ad447d2cf791ecae122894a51ba723901ea132e7fa16cd47c44e4a1769 | 149 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Confidence |
|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 100551 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 41396 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 8247 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 2840 | high |
| Initial Access | T1133 | External Remote Services | 48968 | high |
| Initial Access | T1078 | Valid Accounts | 9480 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 1655 | high |
| Execution | `T1059.004 ` | Unix Shell | 15032 | high |
| Persistence | `T1053.003 ` | Cron | 1448 | high |
| Persistence | T1098 | Account Manipulation | 94 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 90 | high |
| Stealth | `T1070.004 ` | File Deletion | 2048 | high |
| Stealth | `T1070.003 ` | Clear Command History | 68 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 165 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 91775 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 2816 | high |
| Discovery | T1082 | System Information Discovery | 7633 | high |
| Discovery | T1057 | Process Discovery | 1737 | high |
| Discovery | T1083 | File and Directory Discovery | 352 | high |
| Discovery | T1016 | System Network Configuration Discovery | 111 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 78 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 4359 | high |
| Command and Control | T1090 | Proxy | 2325 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 1444 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter). _468 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _365 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _274 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _162 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _98 attempts in this period._
- Patch or take offline anything affected by CVE-2019-5418 (Rails Action View file content disclosure (Accept header)). _96 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _73 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _66 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _46 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _42 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
