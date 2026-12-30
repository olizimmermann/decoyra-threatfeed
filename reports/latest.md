# Threat situation report
Period: last 7 days (2026-12-23 07:59 UTC to 2026-12-30 07:59 UTC)
## Key findings
- **High confidence.** Activity against vpn-gateway is about 18 times its usual level. _(118140 events)_
- **Medium confidence.** Activity against my-kubernetes-ingress-nginx-admission-contr is new: nothing comparable in the earlier periods. _(11 events)_
- **Medium confidence.** Activity against my-geovision-eol-devices-datesetting-cgi-co is new: nothing comparable in the earlier periods. _(9 events)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(502 attempts; first seen by the fleet 47 days ago)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(402 attempts; first seen by the fleet 21 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(392 attempts; first seen by the fleet 39 days ago)_
- **High confidence.** CVE-2021-44228 (Log4Shell) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(297 attempts; first seen by the fleet 46 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download”. _(328 events from 7 addresses)_
- **High confidence.** The largest campaign uses 144 addresses with the same technique set (llm-endpoint). _(927 events)_
- **High confidence.** 1 addresses were confirmed as language-model agents by bait that only such an agent follows. _(each address obeyed a hidden instruction issued to that address only)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 2781061 | 27723 | 10836 | 951 | 1 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events |
|---|---|---|---|---|
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 502 |
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 402 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 392 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 297 |
| CVE-2026-96652 | `Plex Media Server SSRF via /player/timeline protocol parameter ` | `n/a ` | exploited | 191 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 127 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 90 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 89 |
| CVE-2018-10561 | GPON router authentication bypass | `9.8 ` | exploited | 74 |
| CVE-2016-20016 | `MVPower DVR TV-7104HE unauthenticated command execution via /shell ` | `n/a ` | - | 60 |

## Technologies under attack
| Technology | Events | Change |
|---|---|---|
| credential-attack | 272948 | `1.78x ` |
| ssh | 198885 | `1.39x ` |
| vpn-gateway | 118140 | `18.42x ` |
| telnet | 31449 | `0.79x ` |
| rdp | 27958 | `0.77x ` |
| ssh-shell | 24656 | `0.53x ` |
| smb | 21461 | `0.43x ` |
| ssh-login | 17340 | `0.56x ` |
| shell-recon | 13367 | `0.66x ` |
| redis | 12513 | `0.67x ` |
| mysql | 10952 | `0.92x ` |
| postgres | 10083 | `0.86x ` |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download ` | 328 | 7 | medium |
| `GET /api/runtime-config.json?page= ` | 151 | 8 | medium |
| `362da0157081f3dd1d4b3f86da5083ab SSH-2.0-OpenSSH_9.6 ` | 147 | 147 | high |
| `GET /api/.git/config?page= ` | 140 | 7 | medium |
| `GET /api/appsettings.json?page= ` | 138 | 7 | medium |
| `GET /actuator/gateway/routes ` | 125 | 120 | high |
| `{n}.253.144.10:443 ` | 84 | 84 | high |
| `{n}.251.209.228:443 ` | 81 | 81 | high |

## Campaigns
| Techniques | Addresses | Events |
|---|---|---|
| llm-endpoint | 144 | 927 |
| CVE-2025-31324 | 79 | 84 |
| java-spring, llm-endpoint | 77 | 162 |
| env-secrets | 71 | 94 |
| java-spring | 69 | 72 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 606 |
| `hxxp://www[.]virtualbox[.]org/ ` | 283 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 228 |
| `hxxps://modat[.]io/ ` | 175 |
| e374a7ad447d2cf791ecae122894a51ba723901ea132e7fa16cd47c44e4a1769 | 162 |
| f74a8b06db4f8f48f4a19ea5c01bade2a0dfb9290c4ed04a3f1a3eaa298a843d | 162 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 155 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 155 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 155 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 155 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 152 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 152 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 152 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 151 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 151 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Confidence |
|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 215513 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 116234 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 8777 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 3375 | high |
| Initial Access | T1133 | External Remote Services | 154493 | high |
| Initial Access | T1078 | Valid Accounts | 17340 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2567 | high |
| Execution | `T1059.004 ` | Unix Shell | 25168 | high |
| Persistence | `T1053.003 ` | Cron | 2167 | high |
| Persistence | T1098 | Account Manipulation | 152 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 133 | high |
| Persistence | `T1543.002 ` | Systemd Service | 2 | low |
| Stealth | `T1070.004 ` | File Deletion | 2796 | high |
| Stealth | `T1070.003 ` | Clear Command History | 127 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 165 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 272949 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 3960 | high |
| Discovery | T1082 | System Information Discovery | 15260 | high |
| Discovery | T1083 | File and Directory Discovery | 2494 | high |
| Discovery | T1057 | Process Discovery | 2407 | high |
| Discovery | T1016 | System Network Configuration Discovery | 124 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 124 | high |
| Command and Control | T1090 | Proxy | 6144 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 5897 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 2126 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _502 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _402 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _392 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _297 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter). _191 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _127 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _90 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _89 attempts in this period._
- Patch or take offline anything affected by CVE-2018-10561 (GPON router authentication bypass). _74 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2016-20016 (MVPower DVR TV-7104HE unauthenticated command execution via /shell). _60 attempts in this period._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
