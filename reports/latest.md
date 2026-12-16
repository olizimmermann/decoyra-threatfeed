# Threat situation report
Period: last 7 days (2026-12-09 21:50 UTC to 2026-12-16 21:50 UTC) · 20 agents
## Key findings
- **High confidence.** Activity against admin-panel is about 5 times its usual level. _(16496 events on 20 of 20 agents)_
- **High confidence.** Activity against iot-router is about 10 times its usual level. _(14398 events on 20 of 20 agents)_
- **High confidence.** Activity against exchange is about 6 times its usual level. _(1203 events on 20 of 20 agents)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(405 attempts on 15 of 20 agents; first seen by the fleet 7 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(362 attempts on 19 of 20 agents; first seen by the fleet 33 days ago)_
- **High confidence.** CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability) is being attempted, a vulnerability CISA lists as exploited in the wild. _(335 attempts on 20 of 20 agents; first seen by the fleet 33 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(251 attempts on 18 of 20 agents; first seen by the fleet 33 days ago)_
- **High confidence.** 10 request patterns were seen for the first time; the most frequent is “nemesiis-go”. _(1226 events from 46 addresses on 19 of 20 agents)_
- **High confidence.** The largest campaign uses 2453 addresses with the same technique set (admin-panel, iot-router). _(14068 events on 20 of 20 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 4884887 | 36496 | 11763 | 225 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 405 | 15 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 362 | 19 |
| CVE-2026-104935 | Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | `n/a ` | exploited | 335 | 20 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 251 | 18 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 185 | 12 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 168 | 10 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 117 | 15 |
| CVE-2016-20016 | `MVPower DVR TV-7104HE unauthenticated command execution via /shell ` | `n/a ` | - | 76 | 19 |
| CVE-2026-119977 | `WordPress Core unauthenticated upgrade-window staged-installer RCE (setup-config.php under wp-content/upgrade) ` | `n/a ` | exploited | 63 | 3 |
| CVE-2023-42793 | `JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE ` | `n/a ` | exploited, ransomware | 61 | 13 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 102983 | `0.59x ` | 20 |
| credential-attack | 87996 | `0.47x ` | 20 |
| ssh-shell | 33827 | `0.6x ` | 20 |
| smb | 27880 | `0.44x ` | 20 |
| telnet | 25834 | `0.54x ` | 20 |
| rdp | 24006 | `0.57x ` | 20 |
| ssh-login | 18429 | `0.47x ` | 20 |
| mssql | 17210 | `0.28x ` | 20 |
| admin-panel | 16498 | `5.27x ` | 20 |
| smb1 | 15792 | `0.33x ` | 20 |
| iot-router | 14398 | `10.3x ` | 20 |
| shell-recon | 13173 | `0.52x ` | 20 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| nemesiis-go | 1226 | 46 | high |
| `GET /owa/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r=ht ` | 926 | 46 | high |
| `GET /citrix/storeweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a ` | 795 | 34 | high |
| `GET /rdweb/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim%{n}r= ` | 772 | 29 | high |
| `GET /microsoft-server-activesync/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n} ` | 684 | 30 | high |
| `Mozilla/{v} (Windows NT {v}; Win64; x64) NemesIIS-PoC ` | 680 | 15 | high |
| `GET /rdweb/pages/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim ` | 655 | 30 | high |
| `GET /wsuscontent/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a8dim ` | 607 | 27 | high |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 2453 | 14068 | 20 |
| command-injection | 131 | 179 | 16 |
| admin-panel, iot-router | 71 | 71 | 19 |
| env-secrets | 69 | 99 | 20 |
| CVE-2025-31324 | 56 | 58 | 20 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 575 |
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
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 161068 | 20 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 24862 | 20 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 10796 | 20 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 4186 | 20 | high |
| Initial Access | T1133 | External Remote Services | 71607 | 20 | high |
| Initial Access | T1078 | Valid Accounts | 18453 | 20 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2736 | 20 | high |
| Execution | `T1059.004 ` | Unix Shell | 34208 | 20 | high |
| Persistence | `T1053.003 ` | Cron | 2914 | 18 | high |
| Persistence | T1098 | Account Manipulation | 614 | 20 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 114 | 8 | medium |
| Stealth | `T1070.004 ` | File Deletion | 4084 | 20 | high |
| Stealth | `T1070.003 ` | Clear Command History | 411 | 20 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 197 | 13 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 87996 | 20 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 4935 | 20 | high |
| Discovery | T1082 | System Information Discovery | 14288 | 20 | high |
| Discovery | T1057 | Process Discovery | 3340 | 19 | high |
| Discovery | T1083 | File and Directory Discovery | 1688 | 20 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 584 | 18 | high |
| Discovery | T1016 | System Network Configuration Discovery | 283 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 7151 | 20 | high |
| Command and Control | T1090 | Proxy | 5496 | 20 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 2868 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _405 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _362 attempts on 19 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability). _335 attempts on 20 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _251 attempts on 18 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _185 attempts on 12 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _168 attempts on 10 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _117 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2016-20016 (MVPower DVR TV-7104HE unauthenticated command execution via /shell). _76 attempts on 19 agents in this period._
- Patch or take offline anything affected by CVE-2026-119977 (WordPress Core unauthenticated upgrade-window staged-installer RCE (setup-config\[.]php under wp-content/upgrade)). _63 attempts on 3 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2023-42793 (JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE). _61 attempts on 13 agents in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
