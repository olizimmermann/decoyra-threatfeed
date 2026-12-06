# Threat situation report
Period: last 7 days (2026-11-29 00:14 UTC to 2026-12-06 00:14 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against mssql is about 2 times its usual level. _(103077 events on 18 of 18 agents)_
- **High confidence.** Activity against smb1 is about 2 times its usual level. _(81980 events on 18 of 18 agents)_
- **High confidence.** Activity against redis is about 2 times its usual level. _(41293 events on 18 of 18 agents)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(495 attempts on 18 of 18 agents; first seen by the fleet 14 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(403 attempts on 17 of 18 agents; first seen by the fleet 23 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(399 attempts on 16 of 18 agents; first seen by the fleet 22 days ago)_
- **High confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(238 attempts on 14 of 18 agents; first seen by the fleet 21 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} (compatible; ElevenlabsCrawler/{v}; +https\[:]//elevenlabs\[.]io/docs/bots)”. _(7772 events from 6 addresses on 1 of 18 agents)_
- **Medium confidence.** The largest campaign uses 445 addresses with the same technique set (open-proxy-test). _(632 events on 1 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 10005162 | 42751 | 31881 | 1014 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 495 | 18 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 403 | 17 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 399 | 16 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 238 | 14 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 175 | 16 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 124 | 18 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 88 | 10 |
| CVE-2024-12847 | `NETGEAR DGN setup.cgi OS command injection ` | `n/a ` | - | 66 | 17 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 57 | 17 |
| CVE-2022-31260 | ResourceSpace metadata export without authentication | `n/a ` | - | 56 | 13 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| credential-attack | 228439 | `1.34x ` | 18 |
| ssh | 170517 | `1.01x ` | 18 |
| mssql | 103077 | `2.11x ` | 18 |
| smb | 98581 | `1.83x ` | 18 |
| smb1 | 81981 | `2.11x ` | 18 |
| ssh-shell | 56816 | `0.98x ` | 18 |
| telnet | 47650 | `1.01x ` | 18 |
| redis | 41293 | `2.08x ` | 18 |
| rdp | 38420 | `0.87x ` | 18 |
| ssh-login | 37103 | `0.89x ` | 18 |
| shell-recon | 21429 | `0.75x ` | 18 |
| env-secrets | 16411 | `2.06x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} (compatible; ElevenlabsCrawler/{v}; +https://elevenlabs.io/docs/bots) ` | 7772 | 6 | medium |
| `UltimateSmtpSmsScanner/{v} (+authorized) ` | 1589 | 25 | medium |
| `/bin/sh -c 'mkdir -p /tmp/.sc-node && test -w /tmp/.sc-node' ` | 1409 | 455 | medium |
| `/bin/sh -c 'id -u' ` | 1123 | 479 | medium |
| `/bin/sh -c 'mkdir -p /var/tmp/.sc-node && test -w /var/tmp/.sc-node' ` | 916 | 455 | medium |
| `/bin/sh -c 'mkdir -p /dev/shm/.sc-node && test -w /dev/shm/.sc-node' ` | 913 | 453 | medium |
| `/bin/sh -c 'printf %s "$HOME"' ` | 760 | 393 | medium |
| `telnet echo QZ9$((3+4)) ` | 733 | 5 | medium |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| open-proxy-test | 445 | 632 | 1 |
| env-secrets | 96 | 163 | 18 |
| llm-endpoint | 93 | 604 | 18 |
| admin-panel, iot-router | 93 | 94 | 18 |
| CVE-2025-31324 | 91 | 95 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| `hxxp://maxcdn[.]bootstrapcdn[.]com/font-awesome/4[.]3[.]0/css/font-awesome[.]min[.]css?ver=4[.]9[.]8 ` | 778 |
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 528 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 208 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 131 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 131 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 131 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 131 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 129 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 126 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 126 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 126 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 126 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 125 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 123 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 122 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 375011 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 30143 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 18521 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 6596 | 18 | high |
| Initial Access | T1133 | External Remote Services | 120985 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 37111 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2820 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 57398 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 4870 | 18 | high |
| Persistence | T1098 | Account Manipulation | 582 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 267 | 11 | high |
| Persistence | `T1543.002 ` | Systemd Service | 18 | 1 | low |
| Stealth | `T1070.004 ` | File Deletion | 6291 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 693 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 504 | 18 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 228439 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 16158 | 18 | high |
| Discovery | T1082 | System Information Discovery | 22628 | 18 | high |
| Discovery | T1057 | Process Discovery | 5071 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 1665 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 1408 | 17 | high |
| Discovery | T1016 | System Network Configuration Discovery | 160 | 18 | high |
| Command and Control | T1090 | Proxy | 14233 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 12561 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 4821 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _495 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _403 attempts on 17 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _399 attempts on 16 agents in this period._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _238 attempts on 14 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _175 attempts on 16 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _124 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _88 attempts on 10 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-12847 (NETGEAR DGN setup\[.]cgi OS command injection). _66 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _57 attempts on 17 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2022-31260 (ResourceSpace metadata export without authentication). _56 attempts on 13 agents in this period._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
