# Threat situation report
Period: last 7 days (2026-12-25 23:49 UTC to 2027-01-01 23:49 UTC)
## Key findings
- **High confidence.** Activity against vpn-gateway is about 7 times its usual level. _(101795 events)_
- **High confidence.** Activity against my-kubernetes-ingress-nginx-admission-contr is about 4 times its usual level. _(10 events)_
- **Medium confidence.** Activity against my-geovision-eol-devices-datesetting-cgi-co is new: nothing comparable in the earlier periods. _(9 events)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(587 attempts; first seen by the fleet 23 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(390 attempts; first seen by the fleet 50 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(335 attempts; first seen by the fleet 41 days ago)_
- **High confidence.** CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter) is being attempted, a vulnerability CISA lists as exploited in the wild. _(310 attempts; first seen by the fleet 48 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download”. _(328 events from 7 addresses)_
- **High confidence.** The largest campaign uses 152 addresses with the same technique set (llm-endpoint). _(3141 events)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 2330352 | 27852 | 15173 | 874 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events |
|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 587 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 390 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 335 |
| CVE-2026-96652 | `Plex Media Server SSRF via /player/timeline protocol parameter ` | `n/a ` | exploited | 310 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 175 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 91 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 85 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 77 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 67 |
| CVE-2015-3306 | `ProFTPD mod_copy file copy without login ` | `10.0 ` | exploited | 66 |

## Technologies under attack
| Technology | Events | Change |
|---|---|---|
| credential-attack | 217293 | `1.33x ` |
| ssh | 158925 | `1.07x ` |
| vpn-gateway | 101795 | `7.32x ` |
| telnet | 32655 | `0.84x ` |
| rdp | 28079 | `0.79x ` |
| ssh-shell | 27165 | `0.61x ` |
| smb | 23190 | `0.48x ` |
| ssh-login | 19706 | `0.66x ` |
| redis | 14737 | `0.82x ` |
| shell-recon | 14195 | `0.72x ` |
| mysql | 10399 | `0.88x ` |
| postgres | 9952 | `0.86x ` |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download ` | 328 | 7 | medium |
| `362da0157081f3dd1d4b3f86da5083ab SSH-2.0-OpenSSH_9.6 ` | 214 | 214 | high |
| `{n}.253.144.10:443 ` | 127 | 127 | high |
| `{n}.251.209.228:443 ` | 81 | 81 | high |
| `{n}.251.39.132:443 ` | 73 | 73 | high |
| `codex_cli_rs/{v} ` | 66 | 8 | medium |
| `SSH-2.0-OpenSSH_10.7 ` | 63 | 31 | high |
| ssh dasha | 56 | 3 | medium |

## Campaigns
| Techniques | Addresses | Events |
|---|---|---|
| llm-endpoint | 152 | 3141 |
| java-spring | 87 | 94 |
| java-spring, llm-endpoint | 81 | 169 |
| admin-panel, iot-router | 81 | 156 |
| CVE-2025-31324 | 80 | 84 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 613 |
| `hxxp://www[.]virtualbox[.]org/ ` | 298 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 233 |
| `hxxps://modat[.]io/ ` | 181 |
| e374a7ad447d2cf791ecae122894a51ba723901ea132e7fa16cd47c44e4a1769 | 169 |
| f74a8b06db4f8f48f4a19ea5c01bade2a0dfb9290c4ed04a3f1a3eaa298a843d | 169 |
| `hxxps://infrawat[.]ch/ ` | 156 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 155 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 155 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 155 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 155 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 152 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 152 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 152 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 151 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Confidence |
|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 207012 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 98124 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 7751 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 3118 | high |
| Initial Access | T1133 | External Remote Services | 119360 | high |
| Initial Access | T1078 | Valid Accounts | 19707 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2712 | high |
| Execution | `T1059.004 ` | Unix Shell | 27623 | high |
| Persistence | `T1053.003 ` | Cron | 1450 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 510 | high |
| Persistence | T1098 | Account Manipulation | 144 | high |
| Stealth | `T1070.004 ` | File Deletion | 2102 | high |
| Stealth | `T1070.003 ` | Clear Command History | 497 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 569 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 217295 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 3238 | high |
| Discovery | T1082 | System Information Discovery | 16984 | high |
| Discovery | T1083 | File and Directory Discovery | 5371 | high |
| Discovery | T1057 | Process Discovery | 1354 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 153 | high |
| Discovery | T1016 | System Network Configuration Discovery | 136 | high |
| Command and Control | T1090 | Proxy | 6769 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 3316 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 1399 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _587 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _390 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _335 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter). _310 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _175 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _91 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _85 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _77 attempts in this period._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _67 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2015-3306 (ProFTPD mod\_copy file copy without login). _66 attempts in this period, listed by CISA as exploited in the wild._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
