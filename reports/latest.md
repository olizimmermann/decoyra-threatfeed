# Threat situation report
Period: last 7 days (2026-12-09 12:33 UTC to 2026-12-16 12:33 UTC) · 20 agents
## Key findings
- **High confidence.** Activity against admin-panel is about 6 times its usual level. _(17673 events on 20 of 20 agents)_
- **High confidence.** Activity against iot-router is about 14 times its usual level. _(15520 events on 20 of 20 agents)_
- **High confidence.** Activity against exchange is about 6 times its usual level. _(1196 events on 20 of 20 agents)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(392 attempts on 15 of 20 agents; first seen by the fleet 7 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(376 attempts on 18 of 20 agents; first seen by the fleet 33 days ago)_
- **High confidence.** CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability) is being attempted, a vulnerability CISA lists as exploited in the wild. _(331 attempts on 18 of 20 agents; first seen by the fleet 32 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(274 attempts on 18 of 20 agents; first seen by the fleet 33 days ago)_
- **High confidence.** 10 request patterns were seen for the first time; the most frequent is “nemesiis-go”. _(1211 events from 46 addresses on 19 of 20 agents)_
- **High confidence.** The largest campaign uses 2508 addresses with the same technique set (admin-panel, iot-router). _(15073 events on 20 of 20 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 5244906 | 38226 | 13066 | 185 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 392 | 15 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 376 | 18 |
| CVE-2026-104935 | Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | `n/a ` | exploited | 331 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 274 | 18 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 187 | 13 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 144 | 10 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 117 | 15 |
| CVE-2016-20016 | `MVPower DVR TV-7104HE unauthenticated command execution via /shell ` | `n/a ` | - | 95 | 19 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 78 | 20 |
| CVE-2026-119977 | `WordPress Core unauthenticated upgrade-window staged-installer RCE (setup-config.php under wp-content/upgrade) ` | `n/a ` | exploited | 63 | 3 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 111645 | `0.64x ` | 20 |
| credential-attack | 95262 | `0.51x ` | 20 |
| ssh-shell | 36210 | `0.64x ` | 20 |
| smb | 29592 | `0.46x ` | 20 |
| telnet | 27636 | `0.58x ` | 20 |
| rdp | 24660 | `0.58x ` | 20 |
| ssh-login | 20029 | `0.51x ` | 20 |
| mssql | 17908 | `0.29x ` | 20 |
| admin-panel | 17673 | `6.26x ` | 20 |
| smb1 | 16998 | `0.35x ` | 20 |
| iot-router | 15520 | `14.2x ` | 20 |
| shell-recon | 14281 | `0.56x ` | 20 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| nemesiis-go | 1211 | 46 | high |
| `GET /owa/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r=ht ` | 911 | 46 | high |
| `GET /citrix/storeweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a ` | 795 | 34 | high |
| `GET /rdweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r= ` | 772 | 29 | high |
| `GET /microsoft-server-activesync/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n} ` | 684 | 30 | high |
| `Mozilla/{v} (Windows NT {v}; Win64; x64) NemesIIS-PoC ` | 680 | 15 | high |
| `GET /rdweb/pages/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim ` | 655 | 30 | high |
| `GET /(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r=httpco ` | 654 | 34 | high |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 2508 | 15073 | 20 |
| command-injection | 142 | 201 | 16 |
| env-secrets | 75 | 116 | 20 |
| admin-panel, iot-router | 71 | 71 | 18 |
| CVE-2025-31324 | 71 | 73 | 20 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 571 |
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
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 172628 | 20 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 26804 | 20 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 11514 | 20 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 4590 | 20 | high |
| Initial Access | T1133 | External Remote Services | 77827 | 20 | high |
| Initial Access | T1078 | Valid Accounts | 20060 | 20 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2802 | 20 | high |
| Execution | `T1059.004 ` | Unix Shell | 36626 | 20 | high |
| Persistence | `T1053.003 ` | Cron | 3164 | 18 | high |
| Persistence | T1098 | Account Manipulation | 656 | 20 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 110 | 8 | medium |
| Stealth | `T1070.004 ` | File Deletion | 4420 | 20 | high |
| Stealth | `T1070.003 ` | Clear Command History | 447 | 20 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 196 | 15 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 95262 | 20 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 5623 | 20 | high |
| Discovery | T1082 | System Information Discovery | 15504 | 20 | high |
| Discovery | T1057 | Process Discovery | 3616 | 19 | high |
| Discovery | T1083 | File and Directory Discovery | 1823 | 20 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 612 | 18 | high |
| Discovery | T1016 | System Network Configuration Discovery | 285 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 7851 | 20 | high |
| Command and Control | T1090 | Proxy | 6181 | 20 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 3114 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _392 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _376 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability). _331 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _274 attempts on 18 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _187 attempts on 13 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _144 attempts on 10 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _117 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2016-20016 (MVPower DVR TV-7104HE unauthenticated command execution via /shell). _95 attempts on 19 agents in this period._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _78 attempts on 20 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-119977 (WordPress Core unauthenticated upgrade-window staged-installer RCE (setup-config\[.]php under wp-content/upgrade)). _63 attempts on 3 agents in this period, listed by CISA as exploited in the wild._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
