# Threat situation report
Period: last 7 days (2026-12-06 03:02 UTC to 2026-12-13 03:02 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against admin-panel is about 6 times its usual level. _(17441 events on 18 of 18 agents)_
- **High confidence.** Activity against iot-router is about 13 times its usual level. _(14439 events on 18 of 18 agents)_
- **High confidence.** Activity against exchange is about 4 times its usual level. _(940 events on 18 of 18 agents)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(750 attempts on 18 of 18 agents; first seen by the fleet 30 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(493 attempts on 17 of 18 agents; first seen by the fleet 29 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(382 attempts on 18 of 18 agents; first seen by the fleet 21 days ago)_
- **High confidence.** CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability) is being attempted, a vulnerability CISA lists as exploited in the wild. _(326 attempts on 18 of 18 agents; first seen by the fleet 29 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; Reflectionbot/{v}; +https\[:]//reflection.a”. _(2458 events from 10 addresses on 1 of 18 agents)_
- **High confidence.** The largest campaign uses 2032 addresses with the same technique set (admin-panel, iot-router). _(13618 events on 18 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 9485701 | 50316 | 29154 | 1084 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 750 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 493 | 17 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 382 | 18 |
| CVE-2026-104935 | Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | `n/a ` | exploited | 326 | 18 |
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 264 | 12 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 245 | 14 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 211 | 15 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 122 | 18 |
| CVE-2016-20016 | `MVPower DVR TV-7104HE unauthenticated command execution via /shell ` | `n/a ` | - | 102 | 18 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 100 | 9 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 196608 | `1.16x ` | 18 |
| credential-attack | 167994 | `0.89x ` | 18 |
| ssh-shell | 54818 | `0.95x ` | 18 |
| telnet | 45840 | `0.96x ` | 18 |
| smb | 44604 | `0.66x ` | 18 |
| rdp | 42252 | 1x | 18 |
| ssh-login | 33069 | `0.82x ` | 18 |
| mssql | 31649 | `0.49x ` | 18 |
| smb1 | 25792 | `0.5x ` | 18 |
| shell-recon | 22137 | `0.84x ` | 18 |
| admin-panel | 17445 | `6.39x ` | 18 |
| mysql | 15637 | `1.15x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; Reflectionbot/{v}; +https://reflection.a ` | 2458 | 10 | medium |
| nemesiis-go | 972 | 29 | high |
| `GET /owa/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r=ht ` | 692 | 29 | high |
| `Mozilla/{v} (Windows NT {v}; Win64; x64) NemesIIS-PoC ` | 680 | 15 | high |
| `GET /citrix/storeweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a ` | 680 | 28 | high |
| `GET /rdweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r= ` | 652 | 25 | high |
| `GET /microsoft-server-activesync/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n} ` | 584 | 26 | high |
| `GET /rdweb/pages/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim ` | 555 | 26 | high |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 2032 | 13618 | 18 |
| command-injection | 202 | 316 | 16 |
| admin-panel, iot-router | 114 | 116 | 17 |
| CVE-2025-31324 | 112 | 115 | 18 |
| env-secrets | 93 | 194 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 569 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 221 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 153 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 153 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 153 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 153 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 149 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 148 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 147 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 147 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 145 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 145 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 143 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 141 |
| 9d272f1f3e92f7c5efdcfdda0ab92facccd98c340be8be09064060503fd167e4 | 139 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 295409 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 35970 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 20961 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 8382 | 18 | high |
| Initial Access | T1133 | External Remote Services | 135284 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 33124 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 4266 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 55677 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 4802 | 18 | high |
| Persistence | T1098 | Account Manipulation | 936 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 167 | 8 | medium |
| Stealth | `T1070.004 ` | File Deletion | 6655 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 710 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 294 | 16 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 167994 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 9287 | 18 | high |
| Discovery | T1082 | System Information Discovery | 24555 | 18 | high |
| Discovery | T1057 | Process Discovery | 5417 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 2667 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 801 | 18 | high |
| Discovery | T1016 | System Network Configuration Discovery | 329 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 12363 | 18 | high |
| Command and Control | T1090 | Proxy | 12347 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 4733 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _750 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _493 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _382 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability). _326 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _264 attempts on 12 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _245 attempts on 14 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _211 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _122 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2016-20016 (MVPower DVR TV-7104HE unauthenticated command execution via /shell). _102 attempts on 18 agents in this period._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _100 attempts on 9 agents in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
