# Threat situation report
Period: last 7 days (2026-12-05 11:15 UTC to 2026-12-12 11:15 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against admin-panel is about 5 times its usual level. _(14228 events on 18 of 18 agents)_
- **High confidence.** Activity against iot-router is about 10 times its usual level. _(11384 events on 18 of 18 agents)_
- **High confidence.** Activity against exchange is about 2 times its usual level. _(605 events on 18 of 18 agents)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(699 attempts on 18 of 18 agents; first seen by the fleet 29 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(497 attempts on 17 of 18 agents; first seen by the fleet 28 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(422 attempts on 18 of 18 agents; first seen by the fleet 21 days ago)_
- **High confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(206 attempts on 14 of 18 agents; first seen by the fleet 28 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; Reflectionbot/{v}; +https\[:]//reflection.a”. _(2458 events from 10 addresses on 1 of 18 agents)_
- **High confidence.** The largest campaign uses 1300 addresses with the same technique set (admin-panel, iot-router). _(10630 events on 18 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 9321671 | 47937 | 32169 | 1134 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 699 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 497 | 17 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 422 | 18 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 206 | 14 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 200 | 15 |
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 193 | 11 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 121 | 18 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 100 | 9 |
| CVE-2016-20016 | `MVPower DVR TV-7104HE unauthenticated command execution via /shell ` | `n/a ` | - | 90 | 18 |
| CVE-2026-4020 | Gravity SMTP sensitive information exposure via REST API | `n/a ` | - | 89 | 15 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 200902 | `1.19x ` | 18 |
| credential-attack | 171473 | `0.91x ` | 18 |
| ssh-shell | 54391 | `0.94x ` | 18 |
| telnet | 46943 | `0.99x ` | 18 |
| smb | 43834 | `0.64x ` | 18 |
| rdp | 42770 | 1x | 18 |
| ssh-login | 33215 | `0.82x ` | 18 |
| mssql | 30427 | `0.46x ` | 18 |
| smb1 | 24946 | `0.47x ` | 18 |
| shell-recon | 22251 | `0.84x ` | 18 |
| mysql | 16264 | `1.21x ` | 18 |
| postgres | 14693 | `1.13x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; Reflectionbot/{v}; +https://reflection.a ` | 2458 | 10 | medium |
| `Mozilla/{v} (Windows NT {v}; Win64; x64) NemesIIS-PoC ` | 660 | 14 | high |
| nemesiis-go | 598 | 18 | high |
| `e1dd571d415198820a29ae889ac6d5b1 SSH-2.0-Go ` | 461 | 22 | medium |
| `GET /owa/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r=ht ` | 418 | 18 | high |
| `top -b -n 1 \| head -1 2>/dev/null ` | 416 | 302 | medium |
| `free -m \| grep Mem \| awk '{print $2, $3, $4}' ` | 414 | 297 | medium |
| `cat /proc/cpuinfo 2>/dev/null \| grep -m 1 'model name' \| awk '{$1=$2=$3=""; sub(/^ */, ""); print}' ` | 404 | 295 | medium |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 1300 | 10630 | 18 |
| command-injection | 196 | 297 | 16 |
| admin-panel, iot-router | 118 | 121 | 17 |
| CVE-2025-31324 | 112 | 114 | 18 |
| php, wordpress | 97 | 227 | 3 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 565 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 219 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 152 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 152 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 152 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 152 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 148 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 146 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 146 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 145 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 145 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 143 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 140 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 139 |
| 9d272f1f3e92f7c5efdcfdda0ab92facccd98c340be8be09064060503fd167e4 | 136 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 298025 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 33249 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 20014 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 8298 | 18 | high |
| Initial Access | T1133 | External Remote Services | 139249 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 33282 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 3833 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 55244 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 4858 | 18 | high |
| Persistence | T1098 | Account Manipulation | 895 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 171 | 9 | high |
| Stealth | `T1070.004 ` | File Deletion | 6628 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 701 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 307 | 16 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 171473 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 9554 | 18 | high |
| Discovery | T1082 | System Information Discovery | 24761 | 18 | high |
| Discovery | T1057 | Process Discovery | 5472 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 2579 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 748 | 16 | high |
| Discovery | T1016 | System Network Configuration Discovery | 306 | 18 | high |
| Command and Control | T1090 | Proxy | 13023 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 12523 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 4786 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _699 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _497 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _422 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _206 attempts on 14 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _200 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _193 attempts on 11 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _121 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _100 attempts on 9 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2016-20016 (MVPower DVR TV-7104HE unauthenticated command execution via /shell). _90 attempts on 18 agents in this period._
- Patch or take offline anything affected by CVE-2026-4020 (Gravity SMTP sensitive information exposure via REST API). _89 attempts on 15 agents in this period._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
