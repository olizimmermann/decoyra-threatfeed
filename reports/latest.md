# Threat situation report
Period: last 7 days (2026-11-21 20:17 UTC to 2026-11-28 20:17 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against smb1 is about 2 times its usual level. _(54884 events on 18 of 18 agents)_
- **High confidence.** Activity against redis is about 3 times its usual level. _(30582 events on 18 of 18 agents)_
- **High confidence.** Activity against java-spring is about 4 times its usual level. _(1790 events on 18 of 18 agents)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(1359 attempts on 18 of 18 agents; first seen by the fleet 7 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(879 attempts on 18 of 18 agents; first seen by the fleet 15 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(734 attempts on 17 of 18 agents; first seen by the fleet 15 days ago)_
- **High confidence.** CVE-2021-44228 (Log4Shell) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(371 attempts on 9 of 18 agents; first seen by the fleet 14 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; GPTBot/{v}; +https\[:]//openai\[.]com/gptbot)”. _(1540 events from 7 addresses on 1 of 18 agents)_
- **High confidence.** The largest campaign uses 354 addresses with the same technique set (admin-panel, iot-router). _(737 events on 18 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 9994717 | 40208 | 26111 | 1443 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 1359 | 18 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 879 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 734 | 17 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 371 | 9 |
| CVE-2026-65694 | Microweber CMS path traversal via ServeStaticFileController | `n/a ` | - | 235 | 10 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 230 | 17 |
| CVE-2025-3248 | `Langflow unauthenticated RCE via /api/v1/validate/code ` | `n/a ` | exploited, ransomware | 134 | 18 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 125 | 18 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 113 | 17 |
| CVE-2023-1389 | TP-Link Archer command injection | `8.8 ` | exploited | 99 | 18 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| credential-attack | 206990 | `1.46x ` | 18 |
| ssh | 201098 | `1.4x ` | 18 |
| smb | 70929 | `1.78x ` | 18 |
| mssql | 66210 | `1.94x ` | 18 |
| ssh-shell | 65023 | `1.23x ` | 18 |
| smb1 | 54887 | `2.11x ` | 18 |
| ssh-login | 48835 | `1.36x ` | 18 |
| telnet | 44986 | `0.92x ` | 18 |
| rdp | 33620 | `0.65x ` | 18 |
| redis | 30582 | `2.79x ` | 18 |
| shell-recon | 30440 | `1.13x ` | 18 |
| shell-download | 18251 | `1.08x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; GPTBot/{v}; +https://openai.com/gptbot) ` | 1540 | 7 | medium |
| `redis:6379 *2\x0d\x0a$4\x0d\x0aAUTH\x0d\x0a$0\x0d\x0a\x0d\x0a*1\x0d\x0a ` | 1389 | 829 | high |
| `redis:6379 \x0d\x0aPING\x0d\x0a*2\x0d\x0a$4\x0d\x0aAUTH\x0d\x0a$6\x0d\x ` | 1389 | 829 | high |
| `redis:6379 \x0d\x0a$6\x0d\x0a{n}\x0d\x0a*1\x0d\x0a$4\x0d\x0aPING\x0d ` | 1370 | 820 | high |
| `redis:6379 3\x0d\x0a*1\x0d\x0a$4\x0d\x0aPING\x0d\x0a*2\x0d\x0a$4\x0d\x0 ` | 1327 | 797 | high |
| `redis:6379 ost\x0d\x0a*1\x0d\x0a$4\x0d\x0aPING\x0d\x0a*2\x0d\x0a$4\x0d\ ` | 1326 | 796 | high |
| `redis:6379 9\x0d\x0anetcup{n}\x0d\x0a*1\x0d\x0a$4\x0d\x0aPING\x0d\x0a*2 ` | 1325 | 795 | high |
| `redis:6379 AUTH\x0d\x0a$6\x0d\x0avpn{n}\x0d\x0a*1\x0d\x0a$4\x0d\x0aPING ` | 1299 | 781 | high |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 354 | 737 | 18 |
| open-proxy-test | 277 | 352 | 1 |
| admin-panel, iot-router | 129 | 133 | 18 |
| CVE-2025-31324 | 108 | 112 | 18 |
| env-secrets | 98 | 195 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 479 |
| `hxxp://maxcdn[.]bootstrapcdn[.]com/font-awesome/4[.]3[.]0/css/font-awesome[.]min[.]css?ver=4[.]9[.]8 ` | 285 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 200 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 114 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 114 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 114 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 113 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 113 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 112 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 111 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 111 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 110 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 110 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 107 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 105 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 344729 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 17279 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 17121 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 3819 | 18 | high |
| Initial Access | T1133 | External Remote Services | 135322 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 48871 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 4953 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 66852 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 8105 | 18 | high |
| Persistence | T1098 | Account Manipulation | 675 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 474 | 17 | high |
| Stealth | `T1070.004 ` | File Deletion | 8565 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 198 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 715 | 18 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 206990 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 7349 | 18 | high |
| Discovery | T1082 | System Information Discovery | 28927 | 18 | high |
| Discovery | T1057 | Process Discovery | 8291 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 3264 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 603 | 18 | high |
| Discovery | T1016 | System Network Configuration Discovery | 114 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 20502 | 18 | high |
| Command and Control | T1090 | Proxy | 7601 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 7871 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _1359 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _879 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _734 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _371 attempts on 9 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-65694 (Microweber CMS path traversal via ServeStaticFileController). _235 attempts on 10 agents in this period._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _230 attempts on 17 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-3248 (Langflow unauthenticated RCE via /api/v1/validate/code). _134 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _125 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _113 attempts on 17 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2023-1389 (TP-Link Archer command injection). _99 attempts on 18 agents in this period, listed by CISA as exploited in the wild._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
