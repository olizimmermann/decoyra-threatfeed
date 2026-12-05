# Threat situation report
Period: last 7 days (2026-11-28 09:13 UTC to 2026-12-05 09:13 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against mssql is about 2 times its usual level. _(108167 events on 18 of 18 agents)_
- **High confidence.** Activity against smb1 is about 2 times its usual level. _(81873 events on 18 of 18 agents)_
- **High confidence.** Activity against redis is about 2 times its usual level. _(44599 events on 18 of 18 agents)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(491 attempts on 18 of 18 agents; first seen by the fleet 14 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(487 attempts on 17 of 18 agents; first seen by the fleet 22 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(457 attempts on 15 of 18 agents; first seen by the fleet 21 days ago)_
- **High confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(235 attempts on 14 of 18 agents; first seen by the fleet 21 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} (compatible; ElevenlabsCrawler/{v}; +https\[:]//elevenlabs\[.]io/docs/bots)”. _(7772 events from 6 addresses on 1 of 18 agents)_
- **Medium confidence.** The largest campaign uses 463 addresses with the same technique set (open-proxy-test). _(675 events on 1 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 10006274 | 41097 | 29664 | 1326 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 491 | 18 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 487 | 17 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 457 | 15 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 235 | 14 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 183 | 17 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 125 | 18 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 88 | 10 |
| CVE-2024-12847 | `NETGEAR DGN setup.cgi OS command injection ` | `n/a ` | - | 69 | 17 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 62 | 18 |
| CVE-2022-31260 | ResourceSpace metadata export without authentication | `n/a ` | - | 55 | 13 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| credential-attack | 227919 | `1.34x ` | 18 |
| ssh | 163172 | `0.96x ` | 18 |
| mssql | 108187 | `2.28x ` | 18 |
| smb | 98414 | `1.87x ` | 18 |
| smb1 | 81873 | `2.17x ` | 18 |
| ssh-shell | 56717 | `0.97x ` | 18 |
| telnet | 46509 | `0.97x ` | 18 |
| redis | 44599 | `2.37x ` | 18 |
| rdp | 38605 | `0.87x ` | 18 |
| ssh-login | 37327 | `0.89x ` | 18 |
| shell-recon | 22281 | `0.78x ` | 18 |
| env-secrets | 17585 | `2.38x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} (compatible; ElevenlabsCrawler/{v}; +https://elevenlabs.io/docs/bots) ` | 7772 | 6 | medium |
| `UltimateSmtpSmsScanner/{v} (+authorized) ` | 1589 | 25 | medium |
| `/bin/sh -c 'mkdir -p /tmp/.sc-node && test -w /tmp/.sc-node' ` | 1409 | 455 | medium |
| `Mozilla/{v} (l9scan/{v}e27393e2431313e2838313; +https://leakix.net) ` | 1286 | 27 | medium |
| `/bin/sh -c 'id -u' ` | 1123 | 479 | medium |
| `/bin/sh -c 'mkdir -p /var/tmp/.sc-node && test -w /var/tmp/.sc-node' ` | 916 | 455 | medium |
| `/bin/sh -c 'mkdir -p /dev/shm/.sc-node && test -w /dev/shm/.sc-node' ` | 913 | 453 | medium |
| `/bin/sh -c 'printf %s "$HOME"' ` | 760 | 393 | medium |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| open-proxy-test | 463 | 675 | 1 |
| env-secrets | 89 | 148 | 18 |
| admin-panel, iot-router | 80 | 81 | 18 |
| CVE-2025-31324 | 76 | 79 | 18 |
| admin-panel, iot-router | 75 | 160 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| `hxxp://maxcdn[.]bootstrapcdn[.]com/font-awesome/4[.]3[.]0/css/font-awesome[.]min[.]css?ver=4[.]9[.]8 ` | 778 |
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 522 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 207 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 128 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 128 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 128 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 127 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 127 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 125 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 124 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 124 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 123 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 122 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 120 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 120 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 372874 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 31961 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 18963 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 6431 | 18 | high |
| Initial Access | T1133 | External Remote Services | 115520 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 37335 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2929 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 57283 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 5106 | 18 | high |
| Persistence | T1098 | Account Manipulation | 542 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 262 | 11 | high |
| Persistence | `T1543.002 ` | Systemd Service | 18 | 1 | low |
| Stealth | `T1070.004 ` | File Deletion | 6412 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 682 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 525 | 18 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 227919 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 17575 | 18 | high |
| Discovery | T1082 | System Information Discovery | 23503 | 18 | high |
| Discovery | T1057 | Process Discovery | 5271 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 1470 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 1371 | 17 | high |
| Discovery | T1016 | System Network Configuration Discovery | 161 | 18 | high |
| Command and Control | T1090 | Proxy | 13918 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 13093 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 5062 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _491 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _487 attempts on 17 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _457 attempts on 15 agents in this period._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _235 attempts on 14 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _183 attempts on 17 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _125 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _88 attempts on 10 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-12847 (NETGEAR DGN setup\[.]cgi OS command injection). _69 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _62 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2022-31260 (ResourceSpace metadata export without authentication). _55 attempts on 13 agents in this period._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
