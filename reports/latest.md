# Threat situation report
Period: last 7 days (2026-12-11 22:52 UTC to 2026-12-18 22:52 UTC) · 20 agents
## Key findings
- **High confidence.** Activity against iot-router is about 3 times its usual level. _(7707 events on 20 of 20 agents)_
- **High confidence.** Activity against exchange is about 4 times its usual level. _(1048 events on 19 of 20 agents)_
- **Medium confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(359 attempts on 8 of 20 agents; first seen by the fleet 9 days ago)_
- **High confidence.** CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability) is being attempted, a vulnerability CISA lists as exploited in the wild. _(335 attempts on 20 of 20 agents; first seen by the fleet 35 days ago)_
- **High confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(177 attempts on 10 of 20 agents; first seen by the fleet 34 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(171 attempts on 13 of 20 agents; first seen by the fleet 35 days ago)_
- **High confidence.** 10 request patterns were seen for the first time; the most frequent is “GET /clientwebservic/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a”. _(501 events from 22 addresses on 13 of 20 agents)_
- **High confidence.** The largest campaign uses 2050 addresses with the same technique set (admin-panel, iot-router). _(7380 events on 20 of 20 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 2248182 | 24843 | 5024 | 260 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 359 | 8 |
| CVE-2026-104935 | Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | `n/a ` | exploited | 335 | 20 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 177 | 10 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 171 | 13 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 122 | 16 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 84 | 10 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 64 | 12 |
| CVE-2022-31260 | ResourceSpace metadata export without authentication | `n/a ` | - | 37 | 10 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 32 | 20 |
| CVE-2023-42793 | `JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE ` | `n/a ` | exploited, ransomware | 31 | 6 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 58597 | `0.33x ` | 20 |
| credential-attack | 51326 | `0.28x ` | 20 |
| ssh-shell | 18420 | `0.32x ` | 20 |
| smb | 16836 | `0.27x ` | 20 |
| telnet | 16058 | `0.34x ` | 20 |
| rdp | 15992 | `0.38x ` | 20 |
| mssql | 10308 | `0.18x ` | 20 |
| ssh-login | 9431 | `0.24x ` | 20 |
| admin-panel | 8947 | `1.82x ` | 20 |
| smb1 | 8536 | `0.18x ` | 20 |
| iot-router | 7707 | `2.53x ` | 20 |
| shell-recon | 6576 | `0.26x ` | 20 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `GET /clientwebservic/(x(a))/:%e2%{n}%9d,1)%e2%{n}%a8%{n}if%{n}p=0%e2%{n}%a8end%{n}sub%e2%{n}%a8shared%{n}sub%{n}new%e2%{n}%a ` | 501 | 22 | high |
| `Mozilla/{v} (X11; Linux x86_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c ` | 454 | 7 | medium |
| `CONNECT monperatoto.one:{n} ` | 201 | 10 | medium |
| `CONNECT soundrivers.org:{n} ` | 200 | 10 | medium |
| `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11 ` | 145 | 5 | medium |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11 ` | 145 | 5 | medium |
| `SSH-2.0-OpenSSH_8.9p1 ` | 134 | 4 | medium |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_8.9p1 ` | 134 | 4 | medium |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 2050 | 7380 | 20 |
| command-injection | 72 | 87 | 16 |
| llm-endpoint | 49 | 175 | 19 |
| env-secrets | 45 | 53 | 20 |
| admin-panel, iot-router | 43 | 43 | 16 |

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
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 93980 | 20 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 14263 | 20 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 6690 | 20 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 2281 | 20 | high |
| Initial Access | T1133 | External Remote Services | 41533 | 20 | high |
| Initial Access | T1078 | Valid Accounts | 9432 | 20 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 1855 | 20 | high |
| Execution | `T1059.004 ` | Unix Shell | 18604 | 20 | high |
| Persistence | `T1053.003 ` | Cron | 1327 | 19 | high |
| Persistence | T1098 | Account Manipulation | 341 | 20 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 117 | 7 | medium |
| Stealth | `T1070.004 ` | File Deletion | 2065 | 20 | high |
| Stealth | `T1070.003 ` | Clear Command History | 249 | 20 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 195 | 8 | medium |
| Credential Access | `T1110.001 ` | Password Guessing | 51326 | 20 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 2566 | 20 | high |
| Discovery | T1082 | System Information Discovery | 7243 | 20 | high |
| Discovery | T1057 | Process Discovery | 1513 | 20 | high |
| Discovery | T1083 | File and Directory Discovery | 936 | 20 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 264 | 20 | high |
| Discovery | T1016 | System Network Configuration Discovery | 122 | 13 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 3327 | 20 | high |
| Command and Control | T1090 | Proxy | 2223 | 20 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 1310 | 19 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _359 attempts on 8 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-104935 (Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability). _335 attempts on 20 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _177 attempts on 10 agents in this period._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _171 attempts on 13 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _122 attempts on 16 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _84 attempts on 10 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _64 attempts on 12 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2022-31260 (ResourceSpace metadata export without authentication). _37 attempts on 10 agents in this period._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _32 attempts on 20 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2023-42793 (JetBrains TeamCity before 2023.05.4 authentication bypass leading to RCE). _31 attempts on 6 agents in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
