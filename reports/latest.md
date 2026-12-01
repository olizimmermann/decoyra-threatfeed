# Threat situation report
Period: last 7 days (2026-11-24 16:15 UTC to 2026-12-01 16:15 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against mssql is about 3 times its usual level. _(108237 events on 18 of 18 agents)_
- **High confidence.** Activity against smb is about 2 times its usual level. _(97137 events on 18 of 18 agents)_
- **High confidence.** Activity against smb1 is about 3 times its usual level. _(80492 events on 18 of 18 agents)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(889 attempts on 18 of 18 agents; first seen by the fleet 10 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(739 attempts on 18 of 18 agents; first seen by the fleet 18 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(505 attempts on 18 of 18 agents; first seen by the fleet 18 days ago)_
- **High confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(207 attempts on 14 of 18 agents; first seen by the fleet 17 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; GPTBot/{v}; +https\[:]//openai\[.]com/gptbot)”. _(6331 events from 8 addresses on 1 of 18 agents)_
- **Medium confidence.** The largest campaign uses 524 addresses with the same technique set (open-proxy-test). _(794 events on 1 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 10008705 | 36390 | 23198 | 1616 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 889 | 18 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 739 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 505 | 18 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 207 | 14 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 125 | 18 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 68 | 16 |
| CVE-2024-12847 | `NETGEAR DGN setup.cgi OS command injection ` | `n/a ` | - | 64 | 17 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 63 | 18 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 61 | 18 |
| CVE-2023-1389 | TP-Link Archer command injection | `8.8 ` | exploited | 51 | 13 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| credential-attack | 255641 | `1.84x ` | 18 |
| ssh | 219265 | `1.63x ` | 18 |
| mssql | 108245 | `3.12x ` | 18 |
| smb | 97145 | `2.3x ` | 18 |
| smb1 | 80492 | `2.88x ` | 18 |
| ssh-shell | 66985 | `1.3x ` | 18 |
| ssh-login | 48819 | `1.36x ` | 18 |
| redis | 43132 | `3.42x ` | 18 |
| telnet | 42111 | `0.84x ` | 18 |
| rdp | 38448 | `0.82x ` | 18 |
| shell-recon | 29457 | `1.11x ` | 18 |
| shell-download | 15922 | `0.92x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; GPTBot/{v}; +https://openai.com/gptbot) ` | 6331 | 8 | medium |
| `Mozilla/{v} (compatible; ElevenlabsCrawler/{v}; +https://elevenlabs.io/docs/bots) ` | 2817 | 4 | medium |
| `redis:6379 *2\x0d\x0a$4\x0d\x0aAUTH\x0d\x0a$0\x0d\x0a\x0d\x0a*1\x0d\x0a ` | 2728 | 1252 | high |
| `redis:6379 \x0d\x0aPING\x0d\x0a*2\x0d\x0a$4\x0d\x0aAUTH\x0d\x0a$6\x0d\x ` | 2728 | 1252 | high |
| `redis:6379 \x0d\x0a$6\x0d\x0a{n}\x0d\x0a*1\x0d\x0a$4\x0d\x0aPING\x0d ` | 2671 | 1237 | high |
| `redis:6379 3\x0d\x0a*1\x0d\x0a$4\x0d\x0aPING\x0d\x0a*2\x0d\x0a$4\x0d\x0 ` | 2582 | 1208 | high |
| `redis:6379 ost\x0d\x0a*1\x0d\x0a$4\x0d\x0aPING\x0d\x0a*2\x0d\x0a$4\x0d\ ` | 2578 | 1206 | high |
| `redis:6379 9\x0d\x0anetcup{n}\x0d\x0a*1\x0d\x0a$4\x0d\x0aPING\x0d\x0a*2 ` | 2559 | 1197 | high |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| open-proxy-test | 524 | 794 | 1 |
| admin-panel, iot-router | 100 | 209 | 18 |
| admin-panel, iot-router | 98 | 100 | 18 |
| CVE-2025-31324 | 84 | 86 | 18 |
| env-secrets | 81 | 166 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| `hxxp://maxcdn[.]bootstrapcdn[.]com/font-awesome/4[.]3[.]0/css/font-awesome[.]min[.]css?ver=4[.]9[.]8 ` | 545 |
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 490 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 201 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 115 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 115 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 115 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 115 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 114 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 114 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 114 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 112 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 111 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 111 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 110 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 108 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 408062 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 26430 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 20049 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 4881 | 18 | high |
| Initial Access | T1133 | External Remote Services | 143510 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 48854 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 3283 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 67933 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 7046 | 18 | high |
| Persistence | T1098 | Account Manipulation | 671 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 522 | 17 | high |
| Stealth | `T1070.004 ` | File Deletion | 7841 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 392 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 776 | 18 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 255641 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 14633 | 18 | high |
| Discovery | T1082 | System Information Discovery | 28639 | 18 | high |
| Discovery | T1057 | Process Discovery | 7260 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 3243 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 1010 | 18 | high |
| Discovery | T1016 | System Network Configuration Discovery | 95 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 17579 | 18 | high |
| Command and Control | T1090 | Proxy | 11065 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 6814 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _889 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _739 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _505 attempts on 18 agents in this period._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _207 attempts on 14 agents in this period._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _125 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _68 attempts on 16 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-12847 (NETGEAR DGN setup\[.]cgi OS command injection). _64 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _63 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _61 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2023-1389 (TP-Link Archer command injection). _51 attempts on 13 agents in this period, listed by CISA as exploited in the wild._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
