# Threat situation report
Period: last 7 days (2026-12-10 21:18 UTC to 2026-12-17 21:18 UTC) · 20 agents
## Key findings
- **High confidence.** Activity against admin-panel is about 3 times its usual level. _(13449 events on 20 of 20 agents)_
- **High confidence.** Activity against iot-router is about 6 times its usual level. _(11826 events on 20 of 20 agents)_
- **High confidence.** Activity against exchange is about 6 times its usual level. _(1240 events on 19 of 20 agents)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(403 attempts on 15 of 20 agents; first seen by the fleet 8 days ago)_
- **High confidence.** CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability) is being attempted, a vulnerability CISA lists as exploited in the wild. _(335 attempts on 20 of 20 agents; first seen by the fleet 34 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(222 attempts on 16 of 20 agents; first seen by the fleet 34 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(207 attempts on 18 of 20 agents; first seen by the fleet 34 days ago)_
- **High confidence.** 10 request patterns were seen for the first time; the most frequent is “nemesiis-go”. _(1306 events from 47 addresses on 19 of 20 agents)_
- **High confidence.** The largest campaign uses 2178 addresses with the same technique set (admin-panel, iot-router). _(11690 events on 20 of 20 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 3651831 | 30753 | 8807 | 250 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 403 | 15 |
| CVE-2026-104935 | Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | `n/a ` | exploited | 335 | 20 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 222 | 16 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 207 | 18 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 174 | 10 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 135 | 11 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 88 | 14 |
| CVE-2016-20016 | `MVPower DVR TV-7104HE unauthenticated command execution via /shell ` | `n/a ` | - | 50 | 19 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 46 | 20 |
| CVE-2023-42793 | `JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE ` | `n/a ` | exploited, ransomware | 39 | 8 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 80926 | `0.46x ` | 20 |
| credential-attack | 68816 | `0.37x ` | 20 |
| ssh-shell | 26810 | `0.47x ` | 20 |
| smb | 23071 | `0.37x ` | 20 |
| telnet | 20436 | `0.43x ` | 20 |
| rdp | 19983 | `0.47x ` | 20 |
| ssh-login | 13983 | `0.36x ` | 20 |
| admin-panel | 13449 | `3.48x ` | 20 |
| mssql | 13432 | `0.23x ` | 20 |
| smb1 | 12715 | `0.27x ` | 20 |
| iot-router | 11826 | `5.77x ` | 20 |
| shell-recon | 10036 | `0.39x ` | 20 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| nemesiis-go | 1306 | 47 | high |
| `GET /owa/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r=ht ` | 966 | 47 | high |
| `GET /citrix/storeweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a ` | 849 | 35 | high |
| `GET /rdweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r= ` | 832 | 30 | high |
| `GET /microsoft-server-activesync/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n} ` | 724 | 31 | high |
| `GET /rdweb/pages/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim ` | 695 | 31 | high |
| `GET /wsuscontent/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim ` | 647 | 28 | high |
| `GET /mail/owa/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n ` | 635 | 28 | high |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 2178 | 11690 | 20 |
| command-injection | 109 | 135 | 16 |
| env-secrets | 61 | 87 | 20 |
| admin-panel, iot-router | 57 | 57 | 18 |
| llm-endpoint | 50 | 263 | 20 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 593 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 222 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 154 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 154 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 154 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 154 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 150 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 148 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 148 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 147 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 147 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 146 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 146 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 143 |
| 9d272f1f3e92f7c5efdcfdda0ab92facccd98c340be8be09064060503fd167e4 | 139 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 127878 | 20 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 19679 | 20 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 8534 | 20 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 2804 | 20 | high |
| Initial Access | T1133 | External Remote Services | 56137 | 20 | high |
| Initial Access | T1078 | Valid Accounts | 13990 | 20 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2220 | 20 | high |
| Execution | `T1059.004 ` | Unix Shell | 27093 | 20 | high |
| Persistence | `T1053.003 ` | Cron | 2154 | 19 | high |
| Persistence | T1098 | Account Manipulation | 473 | 20 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 131 | 7 | medium |
| Stealth | `T1070.004 ` | File Deletion | 3151 | 20 | high |
| Stealth | `T1070.003 ` | Clear Command History | 341 | 20 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 225 | 10 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 68816 | 20 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 3249 | 20 | high |
| Discovery | T1082 | System Information Discovery | 10922 | 20 | high |
| Discovery | T1057 | Process Discovery | 2462 | 20 | high |
| Discovery | T1083 | File and Directory Discovery | 1349 | 20 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 426 | 19 | high |
| Discovery | T1016 | System Network Configuration Discovery | 206 | 17 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 5448 | 20 | high |
| Command and Control | T1090 | Proxy | 3945 | 20 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 2123 | 19 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _403 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability). _335 attempts on 20 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _222 attempts on 16 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _207 attempts on 18 agents in this period._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _174 attempts on 10 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _135 attempts on 11 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _88 attempts on 14 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2016-20016 (MVPower DVR TV-7104HE unauthenticated command execution via /shell). _50 attempts on 19 agents in this period._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _46 attempts on 20 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2023-42793 (JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE). _39 attempts on 8 agents in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
