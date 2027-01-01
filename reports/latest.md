# Threat situation report
Period: last 7 days (2026-12-25 00:47 UTC to 2027-01-01 00:47 UTC)
## Key findings
- **High confidence.** Activity against vpn-gateway is about 10 times its usual level. _(109933 events)_
- **Medium confidence.** Activity against my-kubernetes-ingress-nginx-admission-contr is about 4 times its usual level. _(10 events)_
- **Medium confidence.** Activity against my-geovision-eol-devices-datesetting-cgi-co is new: nothing comparable in the earlier periods. _(9 events)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(512 attempts; first seen by the fleet 22 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(402 attempts; first seen by the fleet 49 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(328 attempts; first seen by the fleet 40 days ago)_
- **High confidence.** CVE-2021-44228 (Log4Shell) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(234 attempts; first seen by the fleet 48 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download”. _(328 events from 7 addresses)_
- **High confidence.** The largest campaign uses 138 addresses with the same technique set (llm-endpoint). _(2175 events)_
- **High confidence.** 1 addresses were confirmed as language-model agents by bait that only such an agent follows. _(each address obeyed a hidden instruction issued to that address only)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 2446397 | 27540 | 13397 | 882 | 1 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events |
|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 512 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 402 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 328 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 234 |
| CVE-2026-96652 | `Plex Media Server SSRF via /player/timeline protocol parameter ` | `n/a ` | exploited | 191 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 94 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 91 |
| CVE-2026-123158 | OpenSSH password authentication bypass (musl libc without PAM) | `8.1 ` | exploited | 66 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 65 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 56 |

## Technologies under attack
| Technology | Events | Change |
|---|---|---|
| credential-attack | 238562 | `1.49x ` |
| ssh | 172755 | `1.18x ` |
| vpn-gateway | 109933 | `9.76x ` |
| telnet | 32097 | `0.82x ` |
| rdp | 27632 | `0.77x ` |
| ssh-shell | 25945 | `0.57x ` |
| smb | 22578 | `0.46x ` |
| ssh-login | 18529 | `0.61x ` |
| redis | 13795 | `0.76x ` |
| shell-recon | 13503 | `0.68x ` |
| mysql | 10746 | `0.91x ` |
| postgres | 9710 | `0.84x ` |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download ` | 328 | 7 | medium |
| `362da0157081f3dd1d4b3f86da5083ab SSH-2.0-OpenSSH_9.6 ` | 214 | 214 | high |
| `GET /actuator/gateway/routes ` | 188 | 176 | high |
| `GET /api/runtime-config.json?page= ` | 151 | 8 | medium |
| `GET /api/.git/config?page= ` | 140 | 7 | medium |
| `GET /api/appsettings.json?page= ` | 138 | 7 | medium |
| `{n}.253.144.10:443 ` | 127 | 127 | high |
| `{n}.251.209.228:443 ` | 81 | 81 | high |

## Campaigns
| Techniques | Addresses | Events |
|---|---|---|
| llm-endpoint | 138 | 2175 |
| java-spring | 86 | 91 |
| java-spring, llm-endpoint | 81 | 169 |
| admin-panel, iot-router | 81 | 155 |
| CVE-2025-31324 | 79 | 84 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 611 |
| `hxxp://www[.]virtualbox[.]org/ ` | 290 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 229 |
| `hxxps://modat[.]io/ ` | 180 |
| e374a7ad447d2cf791ecae122894a51ba723901ea132e7fa16cd47c44e4a1769 | 168 |
| f74a8b06db4f8f48f4a19ea5c01bade2a0dfb9290c4ed04a3f1a3eaa298a843d | 168 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 155 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 155 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 155 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 155 |
| `hxxps://infrawat[.]ch/ ` | 154 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 152 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 152 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 152 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 151 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Confidence |
|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 211297 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 106452 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 7967 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 3344 | high |
| Initial Access | T1133 | External Remote Services | 131615 | high |
| Initial Access | T1078 | Valid Accounts | 18529 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2495 | high |
| Execution | `T1059.004 ` | Unix Shell | 26397 | high |
| Persistence | `T1053.003 ` | Cron | 1627 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 287 | high |
| Persistence | T1098 | Account Manipulation | 141 | high |
| Persistence | `T1543.002 ` | Systemd Service | 2 | low |
| Stealth | `T1070.004 ` | File Deletion | 2277 | high |
| Stealth | `T1070.003 ` | Clear Command History | 286 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 326 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 238566 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 3525 | high |
| Discovery | T1082 | System Information Discovery | 16078 | high |
| Discovery | T1083 | File and Directory Discovery | 4430 | high |
| Discovery | T1057 | Process Discovery | 1738 | high |
| Discovery | T1016 | System Network Configuration Discovery | 134 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 119 | high |
| Command and Control | T1090 | Proxy | 6304 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 4145 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 1584 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _512 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _402 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _328 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _234 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter). _191 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _94 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _91 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-123158 (OpenSSH password authentication bypass (musl libc without PAM)). _66 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _65 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _56 attempts in this period._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
