# Threat situation report
Period: last 7 days (2026-12-17 18:54 UTC to 2026-12-24 18:54 UTC)
## Key findings
- **High confidence.** Activity against vpn-gateway is about 46 times its usual level. _(57101 events)_
- **Medium confidence.** Activity against ai-agent is new: nothing comparable in the earlier periods. _(17 events)_
- **High confidence.** CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter) is being attempted, a vulnerability CISA lists as exploited in the wild. _(470 attempts; first seen by the fleet 40 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(258 attempts; first seen by the fleet 41 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(244 attempts; first seen by the fleet 33 days ago)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(228 attempts; first seen by the fleet 15 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} (X11; Linux x86\_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c”. _(2010 events from 8 addresses)_
- **High confidence.** The largest campaign uses 301 addresses with the same technique set (admin-panel, iot-router). _(813 events)_
- **High confidence.** 3 addresses were confirmed as language-model agents by bait that only such an agent follows. _(each address obeyed a hidden instruction issued to that address only)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 2008960 | 24569 | 7097 | 785 | 3 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events |
|---|---|---|---|---|
| CVE-2026-96652 | `Plex Media Server SSRF via /player/timeline protocol parameter ` | `n/a ` | exploited | 470 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 258 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 244 |
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 228 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 104 |
| CVE-2019-5418 | Rails Action View file content disclosure (Accept header) | `n/a ` | exploited | 96 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 80 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 75 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 54 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 47 |

## Technologies under attack
| Technology | Events | Change |
|---|---|---|
| credential-attack | 136551 | `0.83x ` |
| ssh | 91227 | `0.58x ` |
| vpn-gateway | 57103 | `45.58x ` |
| telnet | 24492 | `0.58x ` |
| rdp | 24216 | `0.64x ` |
| smb | 17848 | `0.32x ` |
| ssh-shell | 16287 | `0.32x ` |
| ssh-login | 11215 | `0.33x ` |
| postgres | 9083 | `0.75x ` |
| redis | 8331 | `0.41x ` |
| mysql | 8195 | `0.65x ` |
| shell-recon | 7940 | `0.35x ` |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} (X11; Linux x86_64) AppleWebKit/{v} (KHTML, like Gecko) Chrome/{v} Safari/{v} Edg/{v} (c ` | 2010 | 8 | medium |
| `GET /api/.env?page= ` | 550 | 31 | high |
| `GET /api/config.json?page= ` | 402 | 26 | high |
| `1c79d243d7cc6168f823a29a423fef21 SSH-2.0-Go ` | 402 | 5 | medium |
| research | 340 | 12 | high |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2. ` | 201 | 165 | high |
| `f02b0c4629050efa53687c1acd216b58 SSH-2.0-OpenSSH_7.9p1 Raspbian-10+deb10u ` | 188 | 149 | high |
| `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.13 ` | 149 | 114 | high |

## Campaigns
| Techniques | Addresses | Events |
|---|---|---|
| admin-panel, iot-router | 301 | 813 |
| llm-endpoint | 93 | 263 |
| CVE-2025-31324 | 68 | 69 |
| admin-panel, iot-router | 66 | 66 |
| env-secrets | 59 | 73 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 596 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 227 |
| `hxxp://www[.]virtualbox[.]org/ ` | 206 |
| `hxxps://modat[.]io/ ` | 156 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 154 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 154 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 154 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 154 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 152 |
| e374a7ad447d2cf791ecae122894a51ba723901ea132e7fa16cd47c44e4a1769 | 152 |
| f74a8b06db4f8f48f4a19ea5c01bade2a0dfb9290c4ed04a3f1a3eaa298a843d | 152 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 151 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 151 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 150 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 150 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Confidence |
|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 120317 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 60902 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 8798 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 3143 | high |
| Initial Access | T1133 | External Remote Services | 74579 | high |
| Initial Access | T1078 | Valid Accounts | 11242 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 1891 | high |
| Execution | `T1059.004 ` | Unix Shell | 16563 | high |
| Persistence | `T1053.003 ` | Cron | 1798 | high |
| Persistence | T1098 | Account Manipulation | 108 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 38 | high |
| Stealth | `T1070.004 ` | File Deletion | 2406 | high |
| Stealth | `T1070.003 ` | Clear Command History | 60 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 72 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 136551 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 3377 | high |
| Discovery | T1082 | System Information Discovery | 8910 | high |
| Discovery | T1057 | Process Discovery | 2119 | high |
| Discovery | T1083 | File and Directory Discovery | 369 | high |
| Discovery | T1016 | System Network Configuration Discovery | 120 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 95 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 5229 | high |
| Command and Control | T1090 | Proxy | 3302 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 1791 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter). _470 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _258 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _244 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _228 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _104 attempts in this period._
- Patch or take offline anything affected by CVE-2019-5418 (Rails Action View file content disclosure (Accept header)). _96 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _80 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _75 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _54 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _47 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
