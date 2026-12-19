# Threat situation report
Period: last 7 days (2026-12-12 22:16 UTC to 2026-12-19 22:16 UTC) · 20 agents
## Key findings
- **Medium confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(305 attempts on 8 of 20 agents; first seen by the fleet 10 days ago)_
- **Medium confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(77 attempts on 6 of 20 agents; first seen by the fleet 36 days ago)_
- **Medium confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(52 attempts on 8 of 20 agents; first seen by the fleet 36 days ago)_
- **Low confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(51 attempts on 1 of 20 agents; first seen by the fleet 35 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} (X11; Linux x86\_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c”. _(1617 events from 8 addresses on 1 of 20 agents)_
- **High confidence.** The largest campaign uses 1188 addresses with the same technique set (admin-panel, iot-router). _(3209 events on 20 of 20 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 1159225 | 18720 | 2666 | 284 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 305 | 8 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 77 | 6 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 52 | 8 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 51 | 1 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 51 | 4 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 39 | 6 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 36 | 20 |
| CVE-2023-42793 | `JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE ` | `n/a ` | exploited, ransomware | 35 | 4 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 23 | 8 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 19 | 3 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 38211 | `0.22x ` | 20 |
| credential-attack | 33956 | `0.18x ` | 20 |
| rdp | 12334 | `0.29x ` | 20 |
| telnet | 12279 | `0.26x ` | 20 |
| smb | 10881 | `0.18x ` | 20 |
| ssh-shell | 10815 | `0.19x ` | 20 |
| mssql | 5800 | `0.1x ` | 20 |
| smb1 | 5396 | `0.12x ` | 20 |
| ssh-login | 5091 | `0.13x ` | 20 |
| postgres | 4606 | `0.34x ` | 20 |
| admin-panel | 4113 | `0.69x ` | 20 |
| redis | 3682 | `0.16x ` | 20 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} (X11; Linux x86_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c ` | 1617 | 8 | medium |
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
| admin-panel, iot-router | 1188 | 3209 | 20 |
| env-secrets | 46 | 53 | 20 |
| llm-endpoint | 43 | 108 | 17 |
| CVE-2025-31324 | 36 | 36 | 20 |
| admin-panel | 34 | 57 | 20 |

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
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 61917 | 20 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 8109 | 20 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 3466 | 20 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 1551 | 20 | high |
| Initial Access | T1133 | External Remote Services | 28088 | 20 | high |
| Initial Access | T1078 | Valid Accounts | 5092 | 20 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 1021 | 20 | high |
| Execution | `T1059.004 ` | Unix Shell | 10930 | 20 | high |
| Persistence | `T1053.003 ` | Cron | 638 | 10 | high |
| Persistence | T1098 | Account Manipulation | 154 | 19 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 80 | 4 | medium |
| Stealth | `T1070.004 ` | File Deletion | 1088 | 20 | high |
| Stealth | `T1070.003 ` | Clear Command History | 132 | 19 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 142 | 6 | medium |
| Credential Access | `T1110.001 ` | Password Guessing | 33956 | 20 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 1883 | 20 | high |
| Discovery | T1082 | System Information Discovery | 3943 | 20 | high |
| Discovery | T1057 | Process Discovery | 758 | 15 | high |
| Discovery | T1083 | File and Directory Discovery | 501 | 20 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 77 | 9 | medium |
| Discovery | T1016 | System Network Configuration Discovery | 36 | 9 | medium |
| Command and Control | T1105 | Ingress Tool Transfer | 1709 | 18 | high |
| Command and Control | T1090 | Proxy | 901 | 20 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 630 | 9 | medium |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _305 attempts on 8 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _77 attempts on 6 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _52 attempts on 8 agents in this period._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _51 attempts on 1 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _51 attempts on 4 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _39 attempts on 6 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _36 attempts on 20 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2023-42793 (JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE). _35 attempts on 4 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _23 attempts on 8 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _19 attempts on 3 agents in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
