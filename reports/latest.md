# Threat situation report
Period: last 7 days (2026-11-30 08:31 UTC to 2026-12-07 08:31 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against http2-framing is about 4 times its usual level. _(365 events on 18 of 18 agents)_
- **Medium confidence.** Activity against sql-injection is about 3 times its usual level. _(118 events on 8 of 18 agents)_
- **Low confidence.** Activity against log4shell is new: nothing comparable in the earlier periods. _(39 events on 1 of 18 agents)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(506 attempts on 18 of 18 agents; first seen by the fleet 16 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(492 attempts on 18 of 18 agents; first seen by the fleet 24 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(463 attempts on 16 of 18 agents; first seen by the fleet 23 days ago)_
- **High confidence.** CVE-2024-4577 (PHP-CGI argument injection) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(171 attempts on 16 of 18 agents; first seen by the fleet 24 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “/bin/sh -c 'mkdir -p /tmp/.sc-node && test -w /tmp/.sc-node'”. _(1409 events from 455 addresses on 1 of 18 agents)_
- **Medium confidence.** The largest campaign uses 354 addresses with the same technique set (open-proxy-test). _(456 events on 1 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 10000838 | 44519 | 35729 | 990 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 506 | 18 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 492 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 463 | 16 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 171 | 16 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 168 | 12 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 127 | 10 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 121 | 18 |
| CVE-2024-12847 | `NETGEAR DGN setup.cgi OS command injection ` | `n/a ` | - | 71 | 17 |
| CVE-2026-4020 | Gravity SMTP sensitive information exposure via REST API | `n/a ` | - | 54 | 17 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 53 | 16 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| credential-attack | 218997 | `1.24x ` | 18 |
| ssh | 186520 | `1.12x ` | 18 |
| smb | 85887 | `1.48x ` | 18 |
| mssql | 83375 | `1.49x ` | 18 |
| smb1 | 68311 | `1.59x ` | 18 |
| ssh-shell | 56811 | `0.98x ` | 18 |
| telnet | 49471 | `1.05x ` | 18 |
| rdp | 39675 | `0.91x ` | 18 |
| ssh-login | 36246 | `0.88x ` | 18 |
| redis | 34181 | `1.55x ` | 18 |
| shell-recon | 20456 | `0.72x ` | 18 |
| mysql | 16585 | `1.32x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `/bin/sh -c 'mkdir -p /tmp/.sc-node && test -w /tmp/.sc-node' ` | 1409 | 455 | medium |
| `/bin/sh -c 'id -u' ` | 1123 | 479 | medium |
| `/bin/sh -c 'mkdir -p /var/tmp/.sc-node && test -w /var/tmp/.sc-node' ` | 916 | 455 | medium |
| `/bin/sh -c 'mkdir -p /dev/shm/.sc-node && test -w /dev/shm/.sc-node' ` | 913 | 453 | medium |
| `telnet echo QZ9$((3+4)) ` | 777 | 5 | medium |
| `/bin/sh -c 'printf %s "$HOME"' ` | 760 | 393 | medium |
| `rdp 144.202.123.143 ` | 711 | 21 | medium |
| `/bin/sh -c 'mkdir -p /tmp/.cache/.sc-node && test -w /tmp/.cache/.sc-node' ` | 485 | 305 | medium |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| open-proxy-test | 354 | 456 | 1 |
| llm-endpoint | 102 | 608 | 18 |
| admin-panel, iot-router | 96 | 96 | 17 |
| CVE-2025-31324 | 93 | 98 | 18 |
| env-secrets | 87 | 161 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| `hxxp://maxcdn[.]bootstrapcdn[.]com/font-awesome/4[.]3[.]0/css/font-awesome[.]min[.]css?ver=4[.]9[.]8 ` | 778 |
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 536 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 211 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 134 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 134 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 134 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 134 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 131 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 131 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 130 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 129 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 129 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 127 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 124 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 124 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 361011 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 27312 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 17941 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 6790 | 18 | high |
| Initial Access | T1133 | External Remote Services | 131235 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 36273 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2973 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 57501 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 4374 | 18 | high |
| Persistence | T1098 | Account Manipulation | 698 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 311 | 11 | high |
| Persistence | `T1543.002 ` | Systemd Service | 18 | 1 | low |
| Stealth | `T1070.004 ` | File Deletion | 5957 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 722 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 517 | 18 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 218997 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 13629 | 18 | high |
| Discovery | T1082 | System Information Discovery | 21803 | 18 | high |
| Discovery | T1057 | Process Discovery | 4568 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 1874 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 1492 | 17 | high |
| Discovery | T1016 | System Network Configuration Discovery | 205 | 18 | high |
| Command and Control | T1090 | Proxy | 14411 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 11320 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 4315 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _506 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _492 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _463 attempts on 16 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _171 attempts on 16 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _168 attempts on 12 agents in this period._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _127 attempts on 10 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _121 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-12847 (NETGEAR DGN setup\[.]cgi OS command injection). _71 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2026-4020 (Gravity SMTP sensitive information exposure via REST API). _54 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _53 attempts on 16 agents in this period, listed by CISA as exploited in the wild._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
