# Threat situation report
Period: last 7 days (2026-12-04 21:01 UTC to 2026-12-11 21:01 UTC) · 18 agents
## Key findings
- **High confidence.** Activity against admin-panel is about 4 times its usual level. _(11247 events on 18 of 18 agents)_
- **High confidence.** Activity against iot-router is about 8 times its usual level. _(8747 events on 18 of 18 agents)_
- **High confidence.** Activity against http2-framing is about 3 times its usual level. _(448 events on 18 of 18 agents)_
- **High confidence.** CVE-2017-9841 (PHPUnit eval-stdin remote code execution) is being attempted, a vulnerability CISA lists as exploited in the wild. _(642 attempts on 18 of 18 agents; first seen by the fleet 28 days ago)_
- **High confidence.** CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query) is being attempted. _(482 attempts on 17 of 18 agents; first seen by the fleet 28 days ago)_
- **High confidence.** CVE-2025-55182 (React Server Components remote code execution (React2Shell)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(391 attempts on 18 of 18 agents; first seen by the fleet 20 days ago)_
- **High confidence.** CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)) is being attempted, a vulnerability CISA lists as exploited in the wild and used by ransomware groups. _(172 attempts on 11 of 18 agents; first seen by the fleet 2 days ago)_
- **Medium confidence.** 10 request patterns were seen for the first time; the most frequent is “Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; Reflectionbot/{v}; +https\[:]//reflection.a”. _(2458 events from 10 addresses on 1 of 18 agents)_
- **High confidence.** The largest campaign uses 857 addresses with the same technique set (admin-panel, iot-router). _(8061 events on 18 of 18 agents)_

## Numbers
| Events | Attacking addresses | High severity | Blocked now | Language-model agents | New patterns |
|---|---|---|---|---|---|
| 9607435 | 47084 | 33795 | 1150 | 0 | 10 |

## Known exploits
| CVE | Name | CVSS | CISA | Events | Agents |
|---|---|---|---|---|---|
| CVE-2017-9841 | PHPUnit eval-stdin remote code execution | `9.8 ` | exploited | 642 | 18 |
| CVE-2025-30208 | `Vite bypasses server.fs.deny with raw query ` | `n/a ` | - | 482 | 17 |
| CVE-2025-55182 | React Server Components remote code execution (React2Shell) | `n/a ` | exploited, ransomware | 391 | 18 |
| CVE-2026-142748 | `Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP.NET) ` | `n/a ` | exploited, ransomware | 172 | 11 |
| CVE-2024-4577 | PHP-CGI argument injection | `9.8 ` | exploited, ransomware | 160 | 15 |
| CVE-2025-31324 | SAP NetWeaver Visual Composer file upload | `10.0 ` | exploited, ransomware | 139 | 18 |
| CVE-2020-11547 | PRTG Network Monitor information disclosure | `n/a ` | - | 137 | 13 |
| CVE-2021-44228 | Log4Shell | `10.0 ` | exploited, ransomware | 92 | 8 |
| CVE-2026-123158 | OpenSSH password authentication bypass (musl libc without PAM) | `8.1 ` | exploited | 85 | 14 |
| CVE-2016-20016 | `MVPower DVR TV-7104HE unauthenticated command execution via /shell ` | `n/a ` | - | 79 | 18 |

## Technologies under attack
| Technology | Events | Change | Agents |
|---|---|---|---|
| ssh | 203581 | `1.22x ` | 18 |
| credential-attack | 175848 | `0.93x ` | 18 |
| ssh-shell | 54268 | `0.94x ` | 18 |
| telnet | 48198 | `1.02x ` | 18 |
| smb | 46908 | `0.69x ` | 18 |
| rdp | 42895 | `1.01x ` | 18 |
| ssh-login | 33275 | `0.82x ` | 18 |
| mssql | 30273 | `0.45x ` | 18 |
| smb1 | 28550 | `0.55x ` | 18 |
| shell-recon | 22186 | `0.83x ` | 18 |
| mysql | 16903 | `1.28x ` | 18 |
| postgres | 14864 | `1.16x ` | 18 |

## New request patterns
| Pattern | Events | Addresses | Confidence |
|---|---|---|---|
| `Mozilla/{v} AppleWebKit/{v} (KHTML, like Gecko; compatible; Reflectionbot/{v}; +https://reflection.a ` | 2458 | 10 | medium |
| `Mozilla/{v} (Windows NT {v}; Win64; x64) NemesIIS-PoC ` | 660 | 14 | high |
| `e1dd571d415198820a29ae889ac6d5b1 SSH-2.0-Go ` | 461 | 22 | medium |
| `top -b -n 1 \| head -1 2>/dev/null ` | 361 | 271 | medium |
| `free -m \| grep Mem \| awk '{print $2, $3, $4}' ` | 358 | 266 | medium |
| `cat /proc/cpuinfo 2>/dev/null \| grep -m 1 'model name' \| awk '{$1=$2=$3=""; sub(/^ */, ""); print}' ` | 349 | 264 | medium |
| ssh spamcall | 233 | 8 | medium |
| ssh financepost | 218 | 5 | medium |

## Campaigns
| Techniques | Addresses | Events | Agents |
|---|---|---|---|
| admin-panel, iot-router | 857 | 8061 | 18 |
| command-injection | 185 | 276 | 16 |
| CVE-2025-31324 | 130 | 133 | 18 |
| admin-panel, iot-router | 119 | 122 | 17 |
| llm-endpoint | 102 | 633 | 18 |

## Indicators (de-fanged, never fetch)
| Indicator | Attacking addresses |
|---|---|
| a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2 | 560 |
| 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b | 217 |
| e150a1ec81e8e93e1eae2c3a77e66ec6dbd6a3b460f89c1d08aecf422ee401a0 | 151 |
| 2634c3097f98e36865f0c572009c4ffd73316bc8b88ccfe8d196af35f46e2394 | 150 |
| c05b56ab6d3d07ccca6778ebd799bf98dfa2b7f10dd43601f0938f04e5070878 | 150 |
| a883dafc480d466ee04e0d6da986bd78eb1fdd2178d04693723da3a8f95d42f4 | 149 |
| 6d78392a5886177fe5b86e585a0b695a2bcd01a05504b3c4e38bc8eeb21e8326 | 146 |
| 5ecf8d2cc410094e8b82dd0bc178a57f3aa1e80916689beb00fe56148b1b1256 | 145 |
| 6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e | 144 |
| cc10ba3e72e09f1e742e4155968aa081fd309c76b6acf28eea1e3046438f005e | 144 |
| f33ae3bc9a22cd7564990a794789954409977013966fb1a8f43c35776b833a95 | 143 |
| 3c56dd5ed61af7e7b20f54288947a89a4891d181b10fe04560b55c5e82de1fa2 | 142 |
| 53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a | 138 |
| 3b5485dd0909db36922ecd8578f18da11954810e63582f302c10881ac5c47534 | 138 |
| 9d272f1f3e92f7c5efdcfdda0ab92facccd98c340be8be09064060503fd167e4 | 136 |

## ATT&CK techniques
| Tactic | Technique | Name | Events | Agents | Confidence |
|---|---|---|---|---|---|
| Reconnaissance | `T1595.001 ` | Scanning IP Blocks | 305100 | 18 | high |
| Reconnaissance | `T1595.003 ` | Wordlist Scanning | 30371 | 18 | high |
| Reconnaissance | `T1595.002 ` | Vulnerability Scanning | 19358 | 18 | high |
| Reconnaissance | T1594 | Search Victim-Owned Websites | 8285 | 18 | high |
| Initial Access | T1133 | External Remote Services | 142984 | 18 | high |
| Initial Access | T1078 | Valid Accounts | 33342 | 18 | high |
| Initial Access | T1190 | Exploit Public-Facing Application | 3437 | 18 | high |
| Execution | `T1059.004 ` | Unix Shell | 55090 | 18 | high |
| Persistence | `T1053.003 ` | Cron | 4798 | 18 | high |
| Persistence | T1098 | Account Manipulation | 878 | 18 | high |
| Persistence | `T1098.004 ` | SSH Authorized Keys | 148 | 9 | high |
| Stealth | `T1070.004 ` | File Deletion | 6586 | 18 | high |
| Stealth | `T1070.003 ` | Clear Command History | 684 | 18 | high |
| Defense Impairment | `T1222.002 ` | Linux and Mac Permissions | 282 | 16 | high |
| Credential Access | `T1110.001 ` | Password Guessing | 175848 | 18 | high |
| Credential Access | `T1552.001 ` | Credentials In Files | 9702 | 18 | high |
| Discovery | T1082 | System Information Discovery | 24886 | 18 | high |
| Discovery | T1057 | Process Discovery | 5393 | 18 | high |
| Discovery | T1083 | File and Directory Discovery | 2547 | 18 | high |
| Discovery | T1033 | `System Owner/User Discovery ` | 679 | 16 | high |
| Discovery | T1016 | System Network Configuration Discovery | 243 | 18 | high |
| Command and Control | T1090 | Proxy | 12938 | 18 | high |
| Command and Control | T1105 | Ingress Tool Transfer | 12554 | 18 | high |
| Impact | `T1496.001 ` | Compute Hijacking | 4723 | 18 | high |

## Recommendations
- Patch or take offline anything affected by CVE-2017-9841 (PHPUnit eval-stdin remote code execution). _642 attempts on 18 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2025-30208 (Vite bypasses server\[.]fs\[.]deny with raw query). _482 attempts on 17 agents in this period._
- Patch or take offline anything affected by CVE-2025-55182 (React Server Components remote code execution (React2Shell)). _391 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-142748 (Microsoft .NET Framework Remote Code Execution (NemesIIS, IIS ASP\[.]NET)). _172 attempts on 11 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2024-4577 (PHP-CGI argument injection). _160 attempts on 15 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2025-31324 (SAP NetWeaver Visual Composer file upload). _139 attempts on 18 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2020-11547 (PRTG Network Monitor information disclosure). _137 attempts on 13 agents in this period._
- Patch or take offline anything affected by CVE-2021-44228 (Log4Shell). _92 attempts on 8 agents in this period, listed by CISA as exploited in the wild, known ransomware use._
- Patch or take offline anything affected by CVE-2026-123158 (OpenSSH password authentication bypass (musl libc without PAM)). _85 attempts on 14 agents in this period, listed by CISA as exploited in the wild._
- Patch or take offline anything affected by CVE-2016-20016 (MVPower DVR TV-7104HE unauthenticated command execution via /shell). _79 attempts on 18 agents in this period._

## Method and limits
- Source: decoy services (honeypots) on internet-facing servers. They have no legitimate users, so everything recorded is unsolicited.
- Coverage: untargeted, automated activity. The fleet does not see targeted attacks on your organisation, and it does not observe what happens after a successful break-in.
- Confidence: high = seen by at least half of a multi-agent fleet and by ten or more addresses; medium = several addresses or more than one agent; low = a single agent and few addresses.
- Change is measured against the average of the seven preceding periods of equal length.
- ATT&CK techniques describe what a request attempted. No technique succeeded: decoys never execute what they receive.
- CVE dates and scores: CVE Program. Exploited-in-the-wild status: CISA KEV. Origin countries are where a network is registered, not necessarily where an operator sits.
