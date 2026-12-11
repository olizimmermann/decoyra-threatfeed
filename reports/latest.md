# Threat situation report
Period: last 7 days (2026-12-04 03:37 UTC to 2026-12-11 03:37 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against admin-panel is about 3 times its usual level. _(7744 events on 18 of 18 agents)_
- **High confidence.** Activity against iot-router is about 5 times its usual level. _(5439 events on 18 of 18 agents)_
- **High confidence.** Activity against http2-framing is about 3 times its usual level. _(450 events on 18 of 18 agents)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(657 attempts on 18 of 18 agents; first seen by the fleet 28 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(447 attempts on 15 of 18 agents; first seen by the fleet 27 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(423 attempts on 18 of 18 agents; first seen by the fleet 19 days ago)_
- **High confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(171 attempts on 15 of 18 agents; first seen by the fleet 26 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; Reflectionbot/{v}; +https\[:]//reflection.a”. _(2458 events from 10 addresses on 1 of 18 agents)_
- **High confidence.** The largest campaign uses 691 addresses with the same technique set (admin-panel, iot-router). _(4550 events on 18 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 10000541 | 49379 | 32846 | 1135 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 657 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 447 | 15 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 423 | 18 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 171 | 15 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 162 | 15 |
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 124 | 7 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 121 | 18 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 91 | 7 |
| CVE-2026-123158 | OpenSSH password authentication bypass (musl libc without PAM) | `8.1 ` | exploited | 82 | 14 |
| CVE-2026-4020 | Gravity SMTP sensitive information exposure via REST API | `n/a ` | - | 81 | 16 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 200418 | `1.19x ` | 18 |
| credential-attack | 178002 | `0.94x ` | 18 |
| ssh-shell | 53647 | `0.92x ` | 18 |
| telnet | 49217 | `1.04x ` | 18 |
| smb | 45274 | `0.66x ` | 18 |
| rdp | 41615 | `0.97x ` | 18 |
| ssh-login | 33414 | `0.82x ` | 18 |
| mssql | 32041 | `0.47x ` | 18 |
| smb1 | 27220 | `0.51x ` | 18 |
| shell-recon | 21697 | `0.81x ` | 18 |
| mysql | 17305 | `1.32x ` | 18 |
| postgres | 14810 | `1.15x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; Reflectionbot/{v}; +https://reflection.a ` | 2458 | 10 | medium |
| `echo ___GSCAN_END___ ` | 1318 | 268 | medium |
| `e1dd571d415198820a29ae889ac6d5b1 SSH-2.0-Go ` | 461 | 22 | medium |
| `Mozilla/{v} (Windows NT {v}; Win64; x64) NemesIIS-PoC ` | 400 | 14 | high |
| `for f in /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name /sys/class/dmi/id/bios_vendor /sys/class/dmi/id/board_vendor; do printf '%s=' "$f"; cat "$f ` | 344 | 269 | medium |
| `uname -s -m -r 2>/dev/null ` | 342 | 269 | medium |
| `top -b -n 1 \| head -1 2>/dev/null ` | 302 | 239 | medium |
| `free -m \| grep Mem \| awk '{print $2, $3, $4}' ` | 297 | 233 | medium |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 691 | 4550 | 18 |
| command-injection | 173 | 244 | 16 |
| admin-panel, iot-router | 112 | 114 | 17 |
| CVE-2025-31324 | 110 | 113 | 18 |
| llm-endpoint | 108 | 608 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 556 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 217 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 149 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 148 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 148 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 147 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 144 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 144 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 141 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 140 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 140 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 140 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 135 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 132 |
| 9d272f1f3e92f7c5efdcfdda0ab92facccd98c340be8be09064060503fd167e4 | 132 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 303866 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 27869 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 19218 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 8203 | 18 | high |
| Initial Access | T1133 | External Remote Services | 142602 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 33475 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 3389 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 54423 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 4788 | 18 | high |
| Persistence | T1098 | Account Manipulation | 857 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 146 | 10 | high |
| Stealth | `T1070.004 ` | File Deletion | 6528 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 690 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 275 | 17 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 178002 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 9585 | 18 | high |
| Discovery | T1082 | System Information Discovery | 24345 | 18 | high |
| Discovery | T1057 | Process Discovery | 5303 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 2466 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 595 | 16 | high |
| Discovery | T1016 | System Network Configuration Discovery | 185 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 12447 | 18 | high |
| Command and Control | T1090 | Proxy | 12205 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 4715 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _657 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _447 attempts on 15 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _423 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _171 attempts on 15 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _162 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _124 attempts on 7 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _121 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _91 attempts on 7 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-123158 (OpenSSH password authentication bypass (musl libc without PAM)). _82 attempts on 14 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2026-4020 (Gravity SMTP sensitive information exposure via REST API). _81 attempts on 16 agents in this period._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
