# Threat situation report
Period: last 7 days (2026-12-15 23:27 UTC to 2026-12-22 23:27 UTC)
## Key findings
- **High confidence.** Activity against vpn-gateway is about 19 times its usual level. _(24246 events)_
- **Medium confidence.** Activity against ai-agent is new: nothing comparable in the earlier periods. _(17 events)_
- **Medium confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(460 attempts; first seen by the fleet 13 days ago)_
- **High confidence.** CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter) is being attempted, a vulnerability CISA lists as exploited in the wild. _(358 attempts; first seen by the fleet 38 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(188 attempts; first seen by the fleet 40 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(138 attempts; first seen by the fleet 31 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} (X11; Linux x86\_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c”. _(2010 events from 8 addresses)_
- **High confidence.** The largest campaign uses 488 addresses with the same technique set (admin-panel, iot-router). _(1266 events)_
- **High confidence.** 3 addresses were confirmed as language-model agents by bait that only such an agent follows. _(each address obeyed a hidden instruction issued to that address only)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 1404131 | 20782 | 4399 | 470 | 3 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events |
|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 460 |
| CVE-2026-96652 | `Plex Media Server SSRF via /player/timeline protocol parameter ` | `n/a ` | exploited | 358 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 188 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 138 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 107 |
| CVE-2019-5418 | Rails Action View file content disclosure (Accept header) | `n/a ` | exploited | 96 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 73 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 52 |
| CVE-2026-104935 | Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | `n/a ` | exploited | 45 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 42 |

## Technologies under attack
| Technology | Events | Change |
|---|---|---|
| credential-attack | 67873 | `0.4x ` |
| ssh | 47887 | `0.29x ` |
| vpn-gateway | 24250 | `18.68x ` |
| rdp | 20448 | `0.52x ` |
| telnet | 19644 | `0.45x ` |
| smb | 15478 | `0.27x ` |
| ssh-shell | 13261 | `0.25x ` |
| ssh-login | 7868 | `0.22x ` |
| postgres | 7488 | `0.6x ` |
| mssql | 6634 | `0.13x ` |
| redis | 6499 | `0.31x ` |
| mysql | 6328 | `0.48x ` |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} (X11; Linux x86_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c ` | 2010 | 8 | medium |
| `GET /api/.env?page= ` | 454 | 25 | high |
| `1c79d243d7cc6168f823a29a423fef21 SSH-2.0-Go ` | 376 | 3 | medium |
| `GET /api/config.json?page= ` | 307 | 20 | high |
| research | 220 | 9 | medium |
| `CONNECT monperatoto.one:{n} ` | 201 | 10 | medium |
| `CONNECT soundrivers.org:{n} ` | 200 | 10 | medium |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.1 ` | 197 | 55 | medium |

## Campaigns
| Techniques | Addresses | Events |
|---|---|---|
| admin-panel, iot-router | 488 | 1266 |
| llm-endpoint | 65 | 165 |
| env-secrets | 52 | 62 |
| admin-panel | 50 | 89 |
| admin-panel, iot-router | 48 | 48 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 594 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 223 |
| `hxxp://www[.]virtualbox[.]org/ ` | 178 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 154 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 154 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 154 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 154 |
| `hxxps://modat[.]io/ ` | 152 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 150 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 149 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 149 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 149 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 149 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 148 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 147 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Confidence |
|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 88105 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 27954 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 8306 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 2641 | high |
| Initial Access | T1133 | External Remote Services | 38584 | high |
| Initial Access | T1078 | Valid Accounts | 7895 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 1522 | high |
| Execution | `T1059.004 ` | Unix Shell | 13441 | high |
| Persistence | `T1053.003 ` | Cron | 1194 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 96 | medium |
| Persistence | T1098 | Account Manipulation | 95 | high |
| Stealth | `T1070.004 ` | File Deletion | 1773 | high |
| Stealth | `T1070.003 ` | Clear Command History | 70 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 172 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 67873 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 2886 | high |
| Discovery | T1082 | System Information Discovery | 5980 | high |
| Discovery | T1057 | Process Discovery | 1464 | high |
| Discovery | T1083 | File and Directory Discovery | 355 | high |
| Discovery | T1016 | System Network Configuration Discovery | 104 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 65 | medium |
| Command and Control | T1105 | Ingress Tool Transfer | 3559 | high |
| Command and Control | T1090 | Proxy | 1686 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 1190 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _460 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter). _358 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _188 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _138 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _107 attempts in this period._
- Patch or take offline anything affected by CVE-2019-5418 (Rails Action View file content disclosure (Accept header)). _96 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _73 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _52 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability). _45 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _42 attempts in this period, listed by CISA as exploited in the wild._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
