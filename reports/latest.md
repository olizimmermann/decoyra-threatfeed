# Threat situation report
Period: last 7 days (2026-12-07 08:01 UTC to 2026-12-14 08:01 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against admin-panel is about 7 times its usual level. _(18255 events on 18 of 18 agents)_
- **High confidence.** Activity against iot-router is about 14 times its usual level. _(15400 events on 18 of 18 agents)_
- **High confidence.** Activity against exchange is about 5 times its usual level. _(1135 events on 18 of 18 agents)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(578 attempts on 18 of 18 agents; first seen by the fleet 31 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(450 attempts on 17 of 18 agents; first seen by the fleet 30 days ago)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(340 attempts on 13 of 18 agents; first seen by the fleet 5 days ago)_
- **High confidence.** CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability) is being attempted, a vulnerability CISA lists as exploited in the wild. _(325 attempts on 18 of 18 agents; first seen by the fleet 30 days ago)_
- **High confidence.** 10 request patterns were seen for the first time; the most frequent is “nemesiis-go”. _(1157 events from 42 addresses on 17 of 18 agents)_
- **High confidence.** The largest campaign uses 2342 addresses with the same technique set (admin-panel, iot-router). _(14704 events on 18 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 7876009 | 46788 | 22017 | 130 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 578 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 450 | 17 |
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 340 | 13 |
| CVE-2026-104935 | Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | `n/a ` | exploited | 325 | 18 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 297 | 18 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 243 | 14 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 207 | 15 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 108 | 18 |
| CVE-2016-20016 | `MVPower DVR TV-7104HE unauthenticated command execution via /shell ` | `n/a ` | - | 102 | 18 |
| CVE-2026-4020 | Gravity SMTP sensitive information exposure via REST API | `n/a ` | - | 83 | 14 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 168418 | `0.98x ` | 18 |
| credential-attack | 143214 | `0.76x ` | 18 |
| ssh-shell | 48484 | `0.84x ` | 18 |
| smb | 40327 | `0.61x ` | 18 |
| telnet | 39534 | `0.83x ` | 18 |
| rdp | 36904 | `0.87x ` | 18 |
| ssh-login | 28613 | `0.72x ` | 18 |
| mssql | 26773 | `0.42x ` | 18 |
| smb1 | 23900 | `0.48x ` | 18 |
| shell-recon | 19520 | `0.75x ` | 18 |
| admin-panel | 18255 | `6.65x ` | 18 |
| iot-router | 15400 | `13.9x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| nemesiis-go | 1157 | 42 | high |
| `GET /owa/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r=ht ` | 857 | 42 | high |
| `GET /citrix/storeweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a ` | 795 | 34 | high |
| `GET /rdweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r= ` | 772 | 29 | high |
| `GET /microsoft-server-activesync/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n} ` | 684 | 30 | high |
| `Mozilla/{v} (Windows NT {v}; Win64; x64) NemesIIS-PoC ` | 680 | 15 | high |
| `GET /rdweb/pages/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim ` | 655 | 30 | high |
| `GET /(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r=httpco ` | 654 | 34 | high |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 2342 | 14704 | 18 |
| command-injection | 201 | 319 | 16 |
| admin-panel, iot-router | 106 | 107 | 18 |
| env-secrets | 102 | 200 | 18 |
| CVE-2025-31324 | 99 | 102 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 570 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 222 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 154 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 154 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 154 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 154 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 149 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 148 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 147 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 147 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 145 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 145 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 145 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 142 |
| 9d272f1f3e92f7c5efdcfdda0ab92facccd98c340be8be09064060503fd167e4 | 139 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 255911 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 33619 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 18118 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 7459 | 18 | high |
| Initial Access | T1133 | External Remote Services | 115856 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 28657 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 3901 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 49218 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 4298 | 18 | high |
| Persistence | T1098 | Account Manipulation | 850 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 124 | 8 | medium |
| Stealth | `T1070.004 ` | File Deletion | 5987 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 630 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 241 | 16 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 143214 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 8074 | 18 | high |
| Discovery | T1082 | System Information Discovery | 21426 | 18 | high |
| Discovery | T1057 | Process Discovery | 4863 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 2483 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 727 | 18 | high |
| Discovery | T1016 | System Network Configuration Discovery | 292 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 10958 | 18 | high |
| Command and Control | T1090 | Proxy | 10254 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 4235 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _578 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _450 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _340 attempts on 13 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability). _325 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _297 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _243 attempts on 14 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _207 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _108 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2016-20016 (MVPower DVR TV-7104HE unauthenticated command execution via /shell). _102 attempts on 18 agents in this period._
- Patch or take offline anything affected by CVE-2026-4020 (Gravity SMTP sensitive information exposure via REST API). _83 attempts on 14 agents in this period._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
