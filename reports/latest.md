# Threat situation report
Period: last 7 days (2026-11-25 13:58 UTC to 2026-12-02 13:58 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against mssql is about 3 times its usual level. _(122933 events on 18 of 18 agents)_
- **High confidence.** Activity against smb is about 3 times its usual level. _(108324 events on 18 of 18 agents)_
- **High confidence.** Activity against smb1 is about 3 times its usual level. _(91357 events on 18 of 18 agents)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(722 attempts on 18 of 18 agents; first seen by the fleet 11 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(689 attempts on 18 of 18 agents; first seen by the fleet 19 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(638 attempts on 18 of 18 agents; first seen by the fleet 19 days ago)_
- **High confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(210 attempts on 14 of 18 agents; first seen by the fleet 18 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; GPTBot/{v}; +https\[:]//openai\[.]com/gptbot)”. _(7857 events from 8 addresses on 1 of 18 agents)_
- **Medium confidence.** The largest campaign uses 526 addresses with the same technique set (open-proxy-test). _(839 events on 1 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 10005965 | 34545 | 24408 | 1718 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 722 | 18 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 689 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 638 | 18 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 210 | 14 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 108 | 18 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 86 | 17 |
| CVE-2024-12847 | `NETGEAR DGN setup.cgi OS command injection ` | `n/a ` | - | 76 | 17 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 57 | 18 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 57 | 17 |
| CVE-2023-1389 | TP-Link Archer command injection | `8.8 ` | exploited | 54 | 13 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| credential-attack | 270045 | `1.91x ` | 18 |
| ssh | 218732 | `1.61x ` | 18 |
| mssql | 122933 | `3.49x ` | 18 |
| smb | 108325 | `2.53x ` | 18 |
| smb1 | 91358 | `3.17x ` | 18 |
| ssh-shell | 64890 | `1.25x ` | 18 |
| redis | 48357 | `3.69x ` | 18 |
| ssh-login | 46977 | `1.28x ` | 18 |
| telnet | 43175 | `0.87x ` | 18 |
| rdp | 39776 | `0.87x ` | 18 |
| shell-recon | 27437 | `1.02x ` | 18 |
| env-secrets | 16729 | `2.7x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; GPTBot/{v}; +https://openai.com/gptbot) ` | 7857 | 8 | medium |
| `Mozilla/{v} (compatible; ElevenlabsCrawler/{v}; +https://elevenlabs.io/docs/bots) ` | 4705 | 5 | medium |
| `Mozilla/{v} (Linux; Android {v};) AppleWebKit/{v} (HTML, like Gecko) Mobile Safari/{v} (compatible; ` | 2727 | 124 | medium |
| `UltimateSmtpSmsScanner/{v} (+authorized) ` | 1401 | 23 | medium |
| `GET http://maxcdn.bootstrapcdn.com/font-awesome/4.3.0/css/font-awesome.min.css?ver= ` | 990 | 605 | medium |
| `Mozilla/{v} (l9scan/{v}e27393e2431313e2838313; +https://leakix.net) ` | 835 | 22 | medium |
| `rdp 144.202.123.143 ` | 711 | 21 | medium |
| `GET /.env%{n} ` | 647 | 12 | high |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| open-proxy-test | 526 | 839 | 1 |
| admin-panel, iot-router | 88 | 90 | 18 |
| admin-panel, iot-router | 82 | 180 | 18 |
| env-secrets | 77 | 113 | 18 |
| CVE-2025-31324 | 67 | 67 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| `hxxp://maxcdn[.]bootstrapcdn[.]com/font-awesome/4[.]3[.]0/css/font-awesome[.]min[.]css?ver=4[.]9[.]8 ` | 616 |
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 493 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 201 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 119 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 119 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 119 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 118 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 117 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 117 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 117 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 114 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 114 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 113 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 113 |
| 9d272f1f3e92f7c5efdcfdda0ab92facccd98c340be8be09064060503fd167e4 | 113 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 428832 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 28676 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 20322 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 5363 | 18 | high |
| Initial Access | T1133 | External Remote Services | 143970 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 47013 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 3224 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 65664 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 6258 | 18 | high |
| Persistence | T1098 | Account Manipulation | 693 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 508 | 17 | high |
| Persistence | `T1543.002 ` | Systemd Service | 6 | 1 | low |
| Stealth | `T1070.004 ` | File Deletion | 7148 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 437 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 771 | 18 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 270045 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 16189 | 18 | high |
| Discovery | T1082 | System Information Discovery | 27011 | 18 | high |
| Discovery | T1057 | Process Discovery | 6469 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 3049 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 1148 | 18 | high |
| Discovery | T1016 | System Network Configuration Discovery | 88 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 15690 | 18 | high |
| Command and Control | T1090 | Proxy | 12542 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 6032 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _722 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _689 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _638 attempts on 18 agents in this period._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _210 attempts on 14 agents in this period._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _108 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _86 attempts on 17 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-12847 (NETGEAR DGN setup\[.]cgi OS command injection). _76 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _57 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _57 attempts on 17 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2023-1389 (TP-Link Archer command injection). _54 attempts on 13 agents in this period, listed by CISA as exploited in the wild._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
