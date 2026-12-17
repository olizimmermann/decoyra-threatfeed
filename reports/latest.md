# Threat situation report
Period: last 7 days (2026-12-10 10:01 UTC to 2026-12-17 10:01 UTC) · 20 agents
## Key findings
- **High confidence.** Activity against admin-panel is about 4 times its usual level. _(14767 events on 20 of 20 agents)_
- **High confidence.** Activity against iot-router is about 7 times its usual level. _(12949 events on 20 of 20 agents)_
- **High confidence.** Activity against exchange is about 6 times its usual level. _(1242 events on 19 of 20 agents)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(467 attempts on 15 of 20 agents; first seen by the fleet 8 days ago)_
- **High confidence.** CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability) is being attempted, a vulnerability CISA lists as exploited in the wild. _(335 attempts on 20 of 20 agents; first seen by the fleet 33 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(296 attempts on 19 of 20 agents; first seen by the fleet 34 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(227 attempts on 18 of 20 agents; first seen by the fleet 33 days ago)_
- **High confidence.** 10 request patterns were seen for the first time; the most frequent is “nemesiis-go”. _(1306 events from 47 addresses on 19 of 20 agents)_
- **High confidence.** The largest campaign uses 2237 addresses with the same technique set (admin-panel, iot-router). _(12716 events on 20 of 20 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 4314681 | 33374 | 10387 | 246 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 467 | 15 |
| CVE-2026-104935 | Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | `n/a ` | exploited | 335 | 20 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 296 | 19 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 227 | 18 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 174 | 10 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 165 | 11 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 116 | 16 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 64 | 20 |
| CVE-2023-42793 | `JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE ` | `n/a ` | exploited, ransomware | 61 | 13 |
| CVE-2016-20016 | `MVPower DVR TV-7104HE unauthenticated command execution via /shell ` | `n/a ` | - | 60 | 18 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 90118 | `0.51x ` | 20 |
| credential-attack | 76917 | `0.41x ` | 20 |
| ssh-shell | 30361 | `0.53x ` | 20 |
| smb | 25365 | `0.4x ` | 20 |
| telnet | 22626 | `0.47x ` | 20 |
| rdp | 21352 | `0.5x ` | 20 |
| ssh-login | 16183 | `0.41x ` | 20 |
| mssql | 15234 | `0.25x ` | 20 |
| admin-panel | 14767 | `4.14x ` | 20 |
| smb1 | 14263 | `0.3x ` | 20 |
| iot-router | 12949 | `7.29x ` | 20 |
| shell-recon | 11515 | `0.45x ` | 20 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| nemesiis-go | 1306 | 47 | high |
| `GET /owa/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r=ht ` | 966 | 47 | high |
| `GET /citrix/storeweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a ` | 849 | 35 | high |
| `GET /rdweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r= ` | 832 | 30 | high |
| `GET /microsoft-server-activesync/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n} ` | 724 | 31 | high |
| `GET /rdweb/pages/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim ` | 695 | 31 | high |
| `Mozilla/{v} (Windows NT {v}; Win64; x64) NemesIIS-PoC ` | 680 | 15 | high |
| `GET /wsuscontent/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim ` | 647 | 28 | high |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 2237 | 12716 | 20 |
| command-injection | 119 | 156 | 16 |
| admin-panel, iot-router | 63 | 63 | 18 |
| env-secrets | 61 | 87 | 20 |
| CVE-2025-31324 | 59 | 61 | 20 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 588 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 222 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 154 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 154 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 154 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 154 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 150 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 148 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 148 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 147 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 147 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 146 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 146 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 142 |
| 9d272f1f3e92f7c5efdcfdda0ab92facccd98c340be8be09064060503fd167e4 | 139 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 141834 | 20 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 21748 | 20 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 9465 | 20 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 3418 | 20 | high |
| Initial Access | T1133 | External Remote Services | 62527 | 20 | high |
| Initial Access | T1078 | Valid Accounts | 16207 | 20 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2539 | 20 | high |
| Execution | `T1059.004 ` | Unix Shell | 30688 | 20 | high |
| Persistence | `T1053.003 ` | Cron | 2487 | 19 | high |
| Persistence | T1098 | Account Manipulation | 533 | 20 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 137 | 8 | medium |
| Stealth | `T1070.004 ` | File Deletion | 3569 | 20 | high |
| Stealth | `T1070.003 ` | Clear Command History | 370 | 20 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 229 | 12 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 76917 | 20 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 3940 | 20 | high |
| Discovery | T1082 | System Information Discovery | 12528 | 20 | high |
| Discovery | T1057 | Process Discovery | 2836 | 20 | high |
| Discovery | T1083 | File and Directory Discovery | 1475 | 20 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 494 | 19 | high |
| Discovery | T1016 | System Network Configuration Discovery | 248 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 6269 | 20 | high |
| Command and Control | T1090 | Proxy | 4716 | 20 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 2450 | 19 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _467 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability). _335 attempts on 20 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _296 attempts on 19 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _227 attempts on 18 agents in this period._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _174 attempts on 10 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _165 attempts on 11 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _116 attempts on 16 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _64 attempts on 20 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2023-42793 (JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE). _61 attempts on 13 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2016-20016 (MVPower DVR TV-7104HE unauthenticated command execution via /shell). _60 attempts on 18 agents in this period._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
