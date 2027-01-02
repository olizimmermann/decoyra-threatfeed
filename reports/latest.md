# Threat situation report
Period: last 7 days (2026-12-26 14:38 UTC to 2027-01-02 14:38 UTC)
## Key findings
- **High confidence.** Activity against vpn-gateway is about 6 times its usual level. _(95447 events)_
- **High confidence.** Activity against ssh-key-persistence is about 2 times its usual level. _(656 events)_
- **Medium confidence.** Activity against my-geovision-eol-devices-datesetting-cgi-co is new: nothing comparable in the earlier periods. _(9 events)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(639 attempts; first seen by the fleet 24 days ago)_
- **High confidence.** CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter) is being attempted, a vulnerability CISA lists as exploited in the wild. _(358 attempts; first seen by the fleet 49 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(341 attempts; first seen by the fleet 42 days ago)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(318 attempts; first seen by the fleet 50 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download”. _(328 events from 7 addresses)_
- **High confidence.** The largest campaign uses 167 addresses with the same technique set (llm-endpoint). _(3788 events)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 2279095 | 28087 | 18087 | 932 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events |
|---|---|---|---|---|
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 639 |
| CVE-2026-96652 | `Plex Media Server SSRF via /player/timeline protocol parameter ` | `n/a ` | exploited | 358 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 341 |
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 318 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 242 |
| CVE-2019-5418 | Rails Action View file content disclosure (Accept header) | `n/a ` | exploited | 229 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 149 |
| CVE-2015-3306 | `ProFTPD mod_copy file copy without login ` | `10.0 ` | exploited | 106 |
| CVE-2021-41773 | Apache httpd path traversal | `7.5 ` | exploited, ransomware | 106 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 91 |

## Technologies under attack
| Technology | Events | Change |
|---|---|---|
| credential-attack | 205799 | `1.24x ` |
| ssh | 151652 | `1.01x ` |
| vpn-gateway | 95447 | `6.1x ` |
| telnet | 32856 | `0.84x ` |
| ssh-shell | 28245 | `0.64x ` |
| rdp | 28207 | `0.8x ` |
| smb | 23197 | `0.49x ` |
| ssh-login | 20677 | `0.7x ` |
| shell-recon | 15197 | `0.77x ` |
| redis | 14947 | `0.83x ` |
| mysql | 10530 | `0.89x ` |
| postgres | 10125 | `0.88x ` |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download > shell-recon > shell-download ` | 328 | 7 | medium |
| `362da0157081f3dd1d4b3f86da5083ab SSH-2.0-OpenSSH_9.6 ` | 214 | 214 | high |
| `{n}.253.144.10:443 ` | 127 | 127 | high |
| `{n}.251.209.228:443 ` | 81 | 81 | high |
| `SSH-2.0-OpenSSH_10.7 ` | 78 | 36 | high |
| `Mozilla/{v} (compatible; masshier-sni/{v}) ` | 75 | 3 | medium |
| `{n}.251.39.132:443 ` | 73 | 73 | high |
| `echo HGSTART\x0aecho "TTY=$(tty 2>&1)\|${SSH_TTY}"\x0aecho "STTY=$(stty size 2>&1)"\x0aecho "PIDS=$$\|$PPID\|$(readlink /proc/$$/exe 2>/dev/null)\|$(ps -o comm= -p ` | 68 | 9 | medium |

## Campaigns
| Techniques | Addresses | Events |
|---|---|---|
| llm-endpoint | 167 | 3788 |
| java-spring | 87 | 94 |
| CVE-2025-31324 | 82 | 87 |
| java-spring, llm-endpoint | 81 | 169 |
| admin-panel, iot-router | 79 | 82 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 613 |
| `hxxp://www[.]virtualbox[.]org/ ` | 308 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 233 |
| `hxxps://modat[.]io/ ` | 182 |
| e374a7ad447d2cf791ecae122894a51ba723901ea132e7fa16cd47c44e4a1769 | 170 |
| f74a8b06db4f8f48f4a19ea5c01bade2a0dfb9290c4ed04a3f1a3eaa298a843d | 170 |
| `hxxps://infrawat[.]ch/ ` | 159 |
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
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 199158 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 92597 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 7769 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 3034 | high |
| Initial Access | T1133 | External Remote Services | 114533 | high |
| Initial Access | T1078 | Valid Accounts | 20677 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 2956 | high |
| Execution | `T1059.004 ` | Unix Shell | 28689 | high |
| Persistence | `T1053.003 ` | Cron | 1446 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 656 | high |
| Persistence | T1098 | Account Manipulation | 140 | high |
| Stealth | `T1070.004 ` | File Deletion | 2176 | high |
| Stealth | `T1070.003 ` | Clear Command History | 650 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 710 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 205801 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 3277 | high |
| Discovery | T1082 | System Information Discovery | 18280 | high |
| Discovery | T1083 | File and Directory Discovery | 6115 | high |
| Discovery | T1057 | Process Discovery | 1323 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 300 | high |
| Discovery | T1016 | System Network Configuration Discovery | 231 | high |
| Command and Control | T1090 | Proxy | 6898 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 2905 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 1396 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _639 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-96652 (Plex Media Server SSRF via /player/timeline protocol parameter). _358 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _341 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _318 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _242 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2019-5418 (Rails Action View file content disclosure (Accept header)). _229 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _149 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2015-3306 (ProFTPD mod\_copy file copy without login). _106 attempts in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2021-41773 (Apache httpd path traversal). _106 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _91 attempts in this period, listed by CISA as exploited in the wild, known ransomware use._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
