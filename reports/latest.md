# Threat situation report
Period: last 7 days (2026-11-29 17:16 UTC to 2026-12-06 17:16 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against http2-framing is about 5 times its usual level. _(363 events on 18 of 18 agents)_
- **Medium confidence.** Activity against sql-injection is about 2 times its usual level. _(91 events on 8 of 18 agents)_
- **Low confidence.** Activity against service-persistence is new: nothing comparable in the earlier periods. _(18 events on 1 of 18 agents)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(484 attempts on 18 of 18 agents; first seen by the fleet 15 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(440 attempts on 16 of 18 agents; first seen by the fleet 23 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(430 attempts on 18 of 18 agents; first seen by the fleet 23 days ago)_
- **High confidence.** CVE-2020-11547 (PRTG Network Monitor information disclosure) is being attempted. _(240 attempts on 14 of 18 agents; first seen by the fleet 22 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} (compatible; ElevenlabsCrawler/{v}; +https\[:]//elevenlabs\[.]io/docs/bots)”. _(7772 events from 6 addresses on 1 of 18 agents)_
- **Medium confidence.** The largest campaign uses 404 addresses with the same technique set (open-proxy-test). _(558 events on 1 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 9999873 | 44675 | 33841 | 1043 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 484 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 440 | 16 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 430 | 18 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 240 | 14 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 173 | 16 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 121 | 18 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 88 | 10 |
| CVE-2024-12847 | `NETGEAR DGN setup.cgi OS command injection ` | `n/a ` | - | 67 | 17 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 58 | 18 |
| CVE-2022-31260 | ResourceSpace metadata export without authentication | `n/a ` | - | 55 | 13 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| credential-attack | 224298 | `1.3x ` | 18 |
| ssh | 178632 | `1.07x ` | 18 |
| smb | 93837 | `1.7x ` | 18 |
| mssql | 93449 | `1.79x ` | 18 |
| smb1 | 76342 | `1.89x ` | 18 |
| ssh-shell | 56838 | `0.98x ` | 18 |
| telnet | 49102 | `1.04x ` | 18 |
| rdp | 38671 | `0.88x ` | 18 |
| redis | 37686 | `1.79x ` | 18 |
| ssh-login | 36515 | `0.88x ` | 18 |
| shell-recon | 20751 | `0.73x ` | 18 |
| postgres | 16643 | `1.43x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} (compatible; ElevenlabsCrawler/{v}; +https://elevenlabs.io/docs/bots) ` | 7772 | 6 | medium |
| `/bin/sh -c 'mkdir -p /tmp/.sc-node && test -w /tmp/.sc-node' ` | 1409 | 455 | medium |
| `/bin/sh -c 'id -u' ` | 1123 | 479 | medium |
| `/bin/sh -c 'mkdir -p /var/tmp/.sc-node && test -w /var/tmp/.sc-node' ` | 916 | 455 | medium |
| `/bin/sh -c 'mkdir -p /dev/shm/.sc-node && test -w /dev/shm/.sc-node' ` | 913 | 453 | medium |
| `telnet echo QZ9$((3+4)) ` | 765 | 5 | medium |
| `/bin/sh -c 'printf %s "$HOME"' ` | 760 | 393 | medium |
| `rdp 144.202.123.143 ` | 711 | 21 | medium |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| open-proxy-test | 404 | 558 | 1 |
| admin-panel, iot-router | 109 | 109 | 18 |
| llm-endpoint | 98 | 643 | 18 |
| env-secrets | 96 | 166 | 18 |
| CVE-2025-31324 | 90 | 94 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| `hxxp://maxcdn[.]bootstrapcdn[.]com/font-awesome/4[.]3[.]0/css/font-awesome[.]min[.]css?ver=4[.]9[.]8 ` | 778 |
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 533 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 211 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 133 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 133 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 133 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 133 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 131 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 130 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 128 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 128 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 128 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 127 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 124 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 124 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 369761 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 28474 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 18021 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 6773 | 18 | high |
| Initial Access | T1133 | External Remote Services | 126872 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 36539 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2945 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 57459 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 4577 | 18 | high |
| Persistence | T1098 | Account Manipulation | 668 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 274 | 11 | high |
| Persistence | `T1543.002 ` | Systemd Service | 18 | 1 | low |
| Stealth | `T1070.004 ` | File Deletion | 6135 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 683 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 477 | 18 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 224298 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 14742 | 18 | high |
| Discovery | T1082 | System Information Discovery | 22017 | 18 | high |
| Discovery | T1057 | Process Discovery | 4806 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 1800 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 1420 | 17 | high |
| Discovery | T1016 | System Network Configuration Discovery | 182 | 18 | high |
| Command and Control | T1090 | Proxy | 14327 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 11870 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 4523 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _484 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _440 attempts on 16 agents in this period._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _430 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _240 attempts on 14 agents in this period._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _173 attempts on 16 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _121 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _88 attempts on 10 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-12847 (NETGEAR DGN setup\[.]cgi OS command injection). _67 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _58 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2022-31260 (ResourceSpace metadata export without authentication). _55 attempts on 13 agents in this period._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
