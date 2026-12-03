# Threat situation report
Period: last 7 days (2026-11-26 16:42 UTC to 2026-12-03 16:42 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against mssql is about 4 times its usual level. _(132245 events on 18 of 18 agents)_
- **High confidence.** Activity against smb is about 3 times its usual level. _(115616 events on 18 of 18 agents)_
- **High confidence.** Activity against smb1 is about 3 times its usual level. _(99214 events on 18 of 18 agents)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(649 attempts on 18 of 18 agents; first seen by the fleet 20 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(591 attempts on 17 of 18 agents; first seen by the fleet 20 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(535 attempts on 18 of 18 agents; first seen by the fleet 12 days ago)_
- **High confidence.** CVE-2024-4577 (PHP-CGI argument injection) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(195 attempts on 18 of 18 agents; first seen by the fleet 21 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; GPTBot/{v}; +https\[:]//openai\[.]com/gptbot)”. _(9596 events from 8 addresses on 1 of 18 agents)_
- **Medium confidence.** The largest campaign uses 529 addresses with the same technique set (open-proxy-test). _(794 events on 1 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 10005502 | 34211 | 27729 | 1680 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 649 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 591 | 17 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 535 | 18 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 195 | 18 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 168 | 14 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 108 | 18 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 88 | 10 |
| CVE-2024-12847 | `NETGEAR DGN setup.cgi OS command injection ` | `n/a ` | - | 76 | 17 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 61 | 17 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 60 | 17 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| credential-attack | 258240 | `1.67x ` | 18 |
| ssh | 176168 | `1.1x ` | 18 |
| mssql | 132245 | `3.57x ` | 18 |
| smb | 115620 | `2.53x ` | 18 |
| smb1 | 99216 | `3.18x ` | 18 |
| ssh-shell | 54122 | `0.95x ` | 18 |
| redis | 51548 | `3.37x ` | 18 |
| telnet | 44422 | `0.92x ` | 18 |
| ssh-login | 39646 | `0.99x ` | 18 |
| rdp | 38037 | `0.84x ` | 18 |
| shell-recon | 23304 | `0.82x ` | 18 |
| env-secrets | 18884 | 3x | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; GPTBot/{v}; +https://openai.com/gptbot) ` | 9596 | 8 | medium |
| `Mozilla/{v} (compatible; ElevenlabsCrawler/{v}; +https://elevenlabs.io/docs/bots) ` | 6884 | 6 | medium |
| `Mozilla/{v} (Linux; Android {v};) AppleWebKit/{v} (HTML, like Gecko) Mobile Safari/{v} (compatible; ` | 3178 | 124 | medium |
| `UltimateSmtpSmsScanner/{v} (+authorized) ` | 1589 | 25 | medium |
| `GET http://maxcdn.bootstrapcdn.com/font-awesome/4.3.0/css/font-awesome.min.css?ver= ` | 1223 | 731 | medium |
| `Mozilla/{v} (l9scan/{v}e27393e2431313e2838313; +https://leakix.net) ` | 1156 | 25 | medium |
| `rdp 144.202.123.143 ` | 711 | 21 | medium |
| `GET /.env%{n} ` | 647 | 12 | high |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| open-proxy-test | 529 | 794 | 1 |
| env-secrets | 76 | 121 | 18 |
| admin-panel, iot-router | 75 | 77 | 18 |
| admin-panel, iot-router | 74 | 164 | 18 |
| CVE-2025-31324 | 65 | 66 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| `hxxp://maxcdn[.]bootstrapcdn[.]com/font-awesome/4[.]3[.]0/css/font-awesome[.]min[.]css?ver=4[.]9[.]8 ` | 744 |
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 510 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 202 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 124 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 124 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 124 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 122 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 122 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 121 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 121 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 117 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 116 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 116 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 116 |
| 9d272f1f3e92f7c5efdcfdda0ab92facccd98c340be8be09064060503fd167e4 | 116 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 415443 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 32230 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 20356 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 6374 | 18 | high |
| Initial Access | T1133 | External Remote Services | 122478 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 39684 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 3232 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 54787 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 5650 | 18 | high |
| Persistence | T1098 | Account Manipulation | 467 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 306 | 17 | high |
| Persistence | `T1543.002 ` | Systemd Service | 18 | 1 | low |
| Stealth | `T1070.004 ` | File Deletion | 6573 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 532 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 625 | 18 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 258240 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 18888 | 18 | high |
| Discovery | T1082 | System Information Discovery | 24564 | 18 | high |
| Discovery | T1057 | Process Discovery | 5754 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 1209 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 1016 | 18 | high |
| Discovery | T1016 | System Network Configuration Discovery | 110 | 16 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 14185 | 18 | high |
| Command and Control | T1090 | Proxy | 13832 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 5554 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _649 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _591 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _535 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _195 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _168 attempts on 14 agents in this period._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _108 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _88 attempts on 10 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-12847 (NETGEAR DGN setup\[.]cgi OS command injection). _76 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _61 attempts on 17 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _60 attempts on 17 agents in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
