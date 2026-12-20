# Threat situation report
Period: last 7 days (2026-12-13 01:05 UTC to 2026-12-20 01:05 UTC) · 23 agents
## Key findings
- **Medium confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(286 attempts on 7 of 23 agents; first seen by the fleet 10 days ago)_
- **Medium confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(72 attempts on 4 of 23 agents; first seen by the fleet 37 days ago)_
- **Medium confidence.** CVE-2024-4577 (PHP-CGI argument injection) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(55 attempts on 4 of 23 agents; first seen by the fleet 37 days ago)_
- **Low confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(51 attempts on 1 of 23 agents; first seen by the fleet 35 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} (X11; Linux x86\_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c”. _(1680 events from 8 addresses on 1 of 23 agents)_
- **High confidence.** The largest campaign uses 1026 addresses with the same technique set (admin-panel, iot-router). _(2712 events on 21 of 23 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 1005913 | 16398 | 2484 | 283 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 286 | 7 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 72 | 4 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 55 | 4 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 51 | 1 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 49 | 8 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 41 | 5 |
| CVE-2023-42793 | `JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE ` | `n/a ` | exploited, ransomware | 36 | 4 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 22 | 8 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 19 | 3 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 18 | 4 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 35660 | `0.2x ` | 22 |
| credential-attack | 31884 | `0.17x ` | 22 |
| rdp | 11948 | `0.28x ` | 22 |
| telnet | 11903 | `0.25x ` | 23 |
| smb | 10214 | `0.16x ` | 23 |
| ssh-shell | 9842 | `0.17x ` | 21 |
| mssql | 5394 | `0.09x ` | 20 |
| smb1 | 5019 | `0.11x ` | 23 |
| ssh-login | 4607 | `0.12x ` | 21 |
| postgres | 4427 | `0.33x ` | 21 |
| redis | 3576 | `0.16x ` | 21 |
| admin-panel | 3562 | `0.58x ` | 22 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} (X11; Linux x86_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c ` | 1680 | 8 | medium |
| `CONNECT monperatoto.one:{n} ` | 201 | 10 | medium |
| `CONNECT soundrivers.org:{n} ` | 200 | 10 | medium |
| `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11 ` | 147 | 7 | medium |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11 ` | 147 | 7 | medium |
| `SSH-2.0-OpenSSH_8.9p1 ` | 146 | 8 | medium |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_8.9p1 ` | 146 | 8 | medium |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.1 ` | 118 | 11 | medium |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 1026 | 2712 | 21 |
| env-secrets | 45 | 52 | 20 |
| llm-endpoint | 41 | 100 | 14 |
| admin-panel | 34 | 57 | 20 |
| admin-panel, iot-router | 28 | 28 | 14 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 594 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 223 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 154 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 154 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 154 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 154 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 150 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 148 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 148 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 148 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 147 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 146 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 146 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 143 |
| 9d272f1f3e92f7c5efdcfdda0ab92facccd98c340be8be09064060503fd167e4 | 139 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 58448 | 23 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 7497 | 22 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 3444 | 20 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 1507 | 20 | high |
| Initial Access | T1133 | External Remote Services | 26407 | 22 | high |
| Initial Access | T1078 | Valid Accounts | 4608 | 21 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 987 | 20 | high |
| Execution | `T1059.004 ` | Unix Shell | 9945 | 21 | high |
| Persistence | `T1053.003 ` | Cron | 619 | 10 | medium |
| Persistence | T1098 | Account Manipulation | 136 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 79 | 3 | medium |
| Stealth | `T1070.004 ` | File Deletion | 1017 | 20 | high |
| Stealth | `T1070.003 ` | Clear Command History | 115 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 140 | 5 | medium |
| Credential Access | `T1110.001 ` | Password Guessing | 31884 | 22 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 1893 | 20 | high |
| Discovery | T1082 | System Information Discovery | 3674 | 20 | high |
| Discovery | T1057 | Process Discovery | 727 | 14 | high |
| Discovery | T1083 | File and Directory Discovery | 440 | 19 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 73 | 8 | medium |
| Discovery | T1016 | System Network Configuration Discovery | 33 | 7 | medium |
| Command and Control | T1105 | Ingress Tool Transfer | 1571 | 18 | high |
| Command and Control | T1090 | Proxy | 820 | 20 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 611 | 9 | medium |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _286 attempts on 7 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _72 attempts on 4 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _55 attempts on 4 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _51 attempts on 1 agents in this period._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _49 attempts on 8 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _41 attempts on 5 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2023-42793 (JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE). _36 attempts on 4 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _22 attempts on 8 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _19 attempts on 3 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _18 attempts on 4 agents in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
