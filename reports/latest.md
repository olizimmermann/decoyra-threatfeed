# Threat situation report
Period: last 7 days (2026-12-11 18:59 UTC to 2026-12-18 18:59 UTC) · 20 agents
## Key findings
- **High confidence.** Activity against admin-panel is about 2 times its usual level. _(9674 events on 20 of 20 agents)_
- **High confidence.** Activity against iot-router is about 3 times its usual level. _(8410 events on 20 of 20 agents)_
- **High confidence.** Activity against exchange is about 5 times its usual level. _(1127 events on 19 of 20 agents)_
- **Medium confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(359 attempts on 8 of 20 agents; first seen by the fleet 9 days ago)_
- **High confidence.** CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability) is being attempted, a vulnerability CISA lists as exploited in the wild. _(335 attempts on 20 of 20 agents; first seen by the fleet 35 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(191 attempts on 14 of 20 agents; first seen by the fleet 35 days ago)_
- **High confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(177 attempts on 10 of 20 agents; first seen by the fleet 34 days ago)_
- **High confidence.** 10 request patterns were seen for the first time; the most frequent is “GET /clientwebservic/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a”. _(501 events from 22 addresses on 13 of 20 agents)_
- **High confidence.** The largest campaign uses 2063 addresses with the same technique set (admin-panel, iot-router). _(8117 events on 20 of 20 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 2438376 | 25639 | 5546 | 262 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 359 | 8 |
| CVE-2026-104935 | Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | `n/a ` | exploited | 335 | 20 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 191 | 14 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 177 | 10 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 147 | 17 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 107 | 11 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 66 | 13 |
| CVE-2022-31260 | ResourceSpace metadata export without authentication | `n/a ` | - | 37 | 10 |
| CVE-2016-20016 | `MVPower DVR TV-7104HE unauthenticated command execution via /shell ` | `n/a ` | - | 35 | 17 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 32 | 20 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 62653 | `0.36x ` | 20 |
| credential-attack | 54277 | `0.29x ` | 20 |
| ssh-shell | 19971 | `0.35x ` | 20 |
| smb | 17471 | `0.28x ` | 20 |
| telnet | 16639 | `0.35x ` | 20 |
| rdp | 16242 | `0.38x ` | 20 |
| mssql | 10608 | `0.18x ` | 20 |
| ssh-login | 10227 | `0.26x ` | 20 |
| admin-panel | 9674 | `2.04x ` | 20 |
| smb1 | 8907 | `0.19x ` | 20 |
| iot-router | 8410 | `2.92x ` | 20 |
| shell-recon | 7253 | `0.28x ` | 20 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `GET /clientwebservic/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a ` | 501 | 22 | high |
| `Mozilla/{v} (X11; Linux x86_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c ` | 244 | 7 | medium |
| `CONNECT monperatoto.one:{n} ` | 201 | 10 | medium |
| `CONNECT soundrivers.org:{n} ` | 200 | 10 | medium |
| `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11 ` | 145 | 5 | medium |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11 ` | 145 | 5 | medium |
| `SSH-2.0-OpenSSH_8.9p1 ` | 134 | 4 | medium |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_8.9p1 ` | 134 | 4 | medium |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 2063 | 8117 | 20 |
| command-injection | 76 | 90 | 16 |
| llm-endpoint | 49 | 202 | 20 |
| env-secrets | 46 | 54 | 20 |
| admin-panel, iot-router | 45 | 45 | 17 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 594 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 222 |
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
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 98651 | 20 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 15107 | 20 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 7057 | 20 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 2333 | 20 | high |
| Initial Access | T1133 | External Remote Services | 44088 | 20 | high |
| Initial Access | T1078 | Valid Accounts | 10228 | 20 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 1937 | 20 | high |
| Execution | `T1059.004 ` | Unix Shell | 20171 | 20 | high |
| Persistence | `T1053.003 ` | Cron | 1481 | 19 | high |
| Persistence | T1098 | Account Manipulation | 365 | 20 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 117 | 7 | medium |
| Stealth | `T1070.004 ` | File Deletion | 2279 | 20 | high |
| Stealth | `T1070.003 ` | Clear Command History | 268 | 20 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 196 | 9 | medium |
| Credential Access | `T1110.001 ` | Password Guessing | 54277 | 20 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 2530 | 20 | high |
| Discovery | T1082 | System Information Discovery | 7923 | 20 | high |
| Discovery | T1057 | Process Discovery | 1696 | 20 | high |
| Discovery | T1083 | File and Directory Discovery | 1026 | 20 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 297 | 20 | high |
| Discovery | T1016 | System Network Configuration Discovery | 150 | 15 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 3794 | 20 | high |
| Command and Control | T1090 | Proxy | 2500 | 20 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 1464 | 19 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _359 attempts on 8 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability). _335 attempts on 20 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _191 attempts on 14 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _177 attempts on 10 agents in this period._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _147 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _107 attempts on 11 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _66 attempts on 13 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2022-31260 (ResourceSpace metadata export without authentication). _37 attempts on 10 agents in this period._
- Patch or take offline anything affected by CVE-2016-20016 (MVPower DVR TV-7104HE unauthenticated command execution via /shell). _35 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _32 attempts on 20 agents in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
