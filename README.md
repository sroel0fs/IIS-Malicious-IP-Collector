<div align="center">

# 🛡️ IIS Malicious IP Collector

**Turn your IIS and RD Web logs into a reviewed list of attacker IPs. Nothing is blocked until a person says so.**

![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)
![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white)
![Platform: Windows Server](https://img.shields.io/badge/platform-Windows%20Server%20%2B%20IIS-0078D4?logo=windows&logoColor=white)
![Read-only on servers](https://img.shields.io/badge/servers-read--only-brightgreen)
![No credentials stored](https://img.shields.io/badge/credentials-none%20stored-brightgreen)

</div>

Five PowerShell scripts read the IIS logs, the HTTP.sys error logs and the event log of your web servers, find the sources of exploit attempts and **RD Web / RD Gateway brute force**, compare them with your block list and produce a short list for a human to review. No agent, no service, no database, no internet access needed on the servers.

## ✨ Features

- **Exploit hunting.** Finds requests that match ASP.NET WebAdmin and NemesIIS style payloads, and tells you whether any of them got an HTTP 200 (a block list does not undo an execution).
- **RDS brute-force detection.** Counts rejected logins on RD Web Access and RD Gateway per source IP, and separates real users (a few failed attempts) from attackers (dozens to hundreds).
- **HTTP.sys errors and crashes.** HTTP.sys rejects malformed and oversized requests *before* IIS sees them, so those attacks are missing from the IIS logs. The HTTPERR export counts them per source IP, and also lists unexpected reboots, bugchecks and `w3wp.exe` crashes so you can line them up with an attack.
- **Merge across servers.** One list for all servers, minus what is already on your block list (single IPs and CIDR ranges) and minus known-good addresses.
- **Known-good protection.** `never-block.txt` (addresses) and `never-block-users.txt` (accounts, for example an external monitoring account) keep your own, partners' and monitoring traffic out of the list.
- **Range suggestions.** When many candidates sit in one network block, it proposes the smallest covering CIDR range and warns when that range would also hit a known-good address.
- **Forensics.** Optional country, AS number and network name per IP, so you can see which hosting providers and VPN services the attacks come from.
- **Safe by design.** Read-only on the servers apart from one CSV, no stored credentials, never edits the block list, never pushes anything.

## 🔄 How it works

```mermaid
flowchart LR
    S["IIS / RD Web servers<br/>Export-*.ps1"] -->|"ips-*.csv, rds-*.csv"| M["Admin workstation<br/>Merge-AttackerIps.ps1"]
    B[("block.txt<br/>your block list")] --> M
    N["never-block.txt<br/>never-block-users.txt"] --> M
    M --> R["new-candidates.txt<br/>new-candidates-detail.csv<br/>range-suggestions.csv<br/>payload-200s.csv"]
    R --> H{{"Human review"}}
    H -->|"accepted IPs"| B
    R -.optional.-> F["Get-IpForensics.ps1<br/>country, AS, network"]
```

| Script | Runs on | What it does |
|---|---|---|
| `Export-AttackerIps.ps1` | every IIS server | Finds exploit-style requests. Writes `ips-<host>.csv` |
| `Export-RdsIisBruteforce.ps1` | every RD Web Access / RD Gateway server | Finds RDS login attempts. Writes `rds-<host>.csv` |
| `Export-HttpSysAndCrashes.ps1` | every IIS server (elevated) | Reads the HTTPERR logs and the System / Application event logs. Writes `httperr-<host>.csv` and `events-<host>.csv` |
| `Merge-AttackerIps.ps1` | an admin workstation | Merges all CSVs, removes known-good and already-blocked IPs, writes the review files |
| `Get-IpForensics.ps1` | an admin workstation, after the merge | Country, AS number and network name of the candidates (optional) |

## 🚀 Quick start

1. **Export** on a server (elevated PowerShell). It prints one line and writes a CSV:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\Export-AttackerIps.ps1 -OutDir C:\Temp
   ```

2. **Merge** on your workstation, with the exports in one folder and a block list as a local file or a raw URL:

   ```powershell
   .\Merge-AttackerIps.ps1 -InDir C:\ioc -BlockListPath .\block.txt
   ```

3. **Review** the output (see [Reading the output](#-reading-the-output)), add the IPs you accept to your block list and push it yourself.

### Example output

Illustrative values, documentation addresses only:

```
Reports read: WEB-01 (2h old), RDS-01 (2h old), RDS-01 RDS (2h old)
IPs reported: 74   private skipped: 3   never-block: 5   already blocked: 40   below MinHits: 12   excluded accounts: 1
New candidates: 14
   198.51.100.23    hits 0     rds-failed 312   hosts RDS-01   [rds-bruteforce]
   203.0.113.77     hits 140   rds-failed 0     hosts WEB-01   statuses 400 [exploit]
   ...
Range suggestions (1): 5 or more candidates inside one /16
   198.51.100.0/27   6 candidate IPs, 32 addresses, rds-failed 590   successful logins inside: 0
200 responses to payloads: none.
Review before adding. Nothing was changed in the block list.
```

## 🧰 Setup for several servers

**1. Shared folder.** One folder every server can write to and only admins can read. A task running as SYSTEM writes as the computer account (`DOMAIN\HOSTNAME$`), so grant Modify to a group that holds the server computer accounts. Do not store a username or password in a task or script. (Servers in other domains can also keep the CSV locally and be collected from the workstation instead.)

**2. Copy the scripts** to the servers, for example `C:\Scripts\`. The RDS export is only needed on servers that run RD Web Access or RD Gateway.

**3. Test by hand** in an elevated PowerShell (the HTTPERR folder and the System event log need administrator rights):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Scripts\Export-AttackerIps.ps1 -OutDir \\fileserver\ioc
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Scripts\Export-RdsIisBruteforce.ps1 -OutDir \\fileserver\ioc
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Scripts\Export-HttpSysAndCrashes.ps1 -OutDir \\fileserver\ioc
```

**4. Schedule** from an elevated prompt (daily, as SYSTEM):

```
schtasks /Create /TN "IIS-Attacker-IP-Export" /SC DAILY /ST 06:30 /RU SYSTEM /RL HIGHEST /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"C:\Scripts\Export-AttackerIps.ps1\" -OutDir \"\\fileserver\ioc\""
schtasks /Create /TN "RDS-Bruteforce-Export" /SC DAILY /ST 06:35 /RU SYSTEM /RL HIGHEST /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"C:\Scripts\Export-RdsIisBruteforce.ps1\" -OutDir \"\\fileserver\ioc\""
schtasks /Create /TN "HttpSys-Errors-Export" /SC DAILY /ST 06:40 /RU SYSTEM /RL HIGHEST /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"C:\Scripts\Export-HttpSysAndCrashes.ps1\" -OutDir \"\\fileserver\ioc\""
```

**5. Run the merge** on the workstation. The block list can be a raw URL of your own repository:

```powershell
.\Merge-AttackerIps.ps1 -InDir \\fileserver\ioc -BlockListUrl https://raw.githubusercontent.com/<owner>/<repo>/main/block.txt
```

Use `-BlockListPath` with a local copy if you also want IPs you added locally but have not pushed to count as blocked. Use `-OutDir` to choose where the result files go (default: the current folder).

### Block list format

A plain text file, one IP or CIDR range per line, `#` starts a comment:

```
203.0.113.10
198.51.100.0/24      # hosting provider, brute force
2001:db8::/32
```

IPv4 must be four plain decimal octets. Truncated addresses such as `203.0.113` and octal forms such as `010.0.0.1` are reported as errors, not guessed.

## 🤝 Keeping known-good IPs out

Anything in `never-block.txt` is never proposed as a candidate, whatever its request count. Use it for your own public NAT, proxy and VPN addresses, authorised scanners (SOC, pentest), suppliers and partners, and external monitoring.

```
# Own addresses
203.0.113.10        # office NAT
# Authorised scanner
198.51.100.0/28     # SOC supplier scanner range
```

- One IP or CIDR range per line. Private ranges (10/8, 172.16/12, 192.168/16, 100.64/10, loopback, link-local) are always skipped and need no entry.
- The file is read from the script folder. Override with `-NeverBlockPath`. The merge warns if it is missing, because then nothing is protected.
- A malformed line is reported as a warning and ignored.
- An excluded IP still shows in `payload-200s.csv` with `on_blocklist = never-block`, so a known-good address that sent a payload is not hidden from you.
- A suggested range that contains a never-block address is marked `CHECK before blocking`.

### Excluding accounts: `never-block-users.txt`

Some accounts log in from many changing addresses, for example an external monitoring account. Listing every address is fragile, so the merge can also exclude by account name (`-ExcludeUsersPath`):

```
# One account per line, same spelling as in the IIS log, # starts a comment
svc-monitor@example.com    # external monitoring
CONTOSO\svc-monitor
```

- An IP is skipped as an RDS brute-force candidate when it has successful logins and **all** of them belong to listed accounts. Names are compared without case.
- An IP with no successful login, or with a login by any other account, is not affected. A listed account therefore cannot hide an attacker who also guessed a real user.
- Exploit requests from such an IP are still reported.

> Both exclusion files hold your own addresses and account names. They are in `.gitignore` so they are not committed by accident.

## 🔎 Reading the output

Review in this order.

**1. `payload-200s.csv`**: every IP that got an HTTP 200 to an exploit request, blocked or not.

| Assessment | Meaning | Action |
|---|---|---|
| page-sized, likely rejected | The size matches a normal or error page | Confirm with the ASP.NET 1309 events at the same second if in doubt |
| SMALL body, check the server | Under `-SmallBytes` (default 600). A working payload usually returns a tiny body | Check process history, ASP.NET events and perimeter logs for that second |
| size unknown | That server runs an older export script | Replace the script there |

**2. `new-candidates-detail.csv`** (and `new-candidates.txt`, one IP per line, ready to paste): columns `ip, total_hits, hosts, first_utc, last_utc, statuses, reason, rds_failed, rds_success`.

- `reason = exploit`: at least `-MinHits` (default 1) exploit requests. A status of `400` means request validation rejected the request.
- `reason = rds-bruteforce`: at least `-MinRdsFailures` (default 20) rejected RD Web logins plus RD Gateway 401s.
- `rds_success`: successful RDS logins from the same IP. Check IPs with a value above 0 before blocking.

**3. `range-suggestions.csv`**: when at least `-MinRangeIps` (default 5) candidates sit inside one /16, the smallest CIDR range that covers them is proposed, unless it exceeds `-MaxRangeAddresses` (default 8192, a /19). Ranges are suggestions only and never written to `new-candidates.txt`. A range with `successful_login_ips_inside` or `never_block_overlap` above 0 would also block an address that logged in successfully or that is on your exclusion list.

**4. `server-events.csv`** and `httperr-review.csv`:

- HTTPERR is **review only** by default: IPs with at least `-MinHttpErrEvents` (default 20) not-harmless HTTPERR lines go to `httperr-review.csv`, not to the candidates, because legitimate clients also produce them. Add `-HttpErrCandidates` to make them candidates (`reason = httperr`). Idle keep-alive timeouts, dropped or reset connections and stopped app pools do not count. Malformed requests (`BadRequest`, `Verb`, `URL`, `Header`, `FieldLength`), `Timer_HeaderWait` and `Timer_MinBytesPerSecond` (slow-connection attacks) do.
- With `-HttpErrCandidates`, `httperr_bad` in `new-candidates-detail.csv` holds the count. The `reasons` column of `httperr-<host>.csv` shows which reasons, if you want to look at the source file.
- `server-events.csv` combines the `events-<host>.csv` files: `unexpected-reboot` (Kernel-Power 41), `unexpected-shutdown` (6008), `bugcheck` (1001), `w3wp-crash` and, for context, `planned-restart` (1074). The merge lists the unexpected ones in the console. Compare their time with the `first_utc` / `last_utc` of the `httperr` candidates.

**Skipped before the comparison:** private addresses, `never-block.txt` entries and anything already covered by the block list. The console summary counts each group.

## 🌍 Where do the candidates come from: `Get-IpForensics.ps1`

Adds the country, AS number, network name and registered prefix to the candidate IPs:

```powershell
.\Get-IpForensics.ps1                                        # newest results\<date>\new-candidates-detail.csv
.\Get-IpForensics.ps1 -CandidatesPath .\new-candidates.txt -ReverseDns
```

- Output next to the input: `ip-forensics.csv` (one row per IP, with the merge evidence), `forensics-by-asn.csv` and `forensics-by-country.csv`.
- Uses Team Cymru's IP-to-ASN service through plain DNS TXT lookups: no account, no key. **Every IP you look up is sent as a DNS query through your resolver to Team Cymru.** Do not run it on addresses you do not want to leave your network.
- Answers are cached for 30 days in `ip-forensics-cache.xml` (`-CacheDays`, `-NoCache`). IPv4 and IPv6 are supported; `-ReverseDns` also looks up the PTR name (slower).
- The country is where an address is registered, not where the attacker is. The network name is the better clue. Many candidates in one network may justify blocking the network, but check first whether a large ISP or cloud provider is behind it.

## 🧯 What the HTTP.sys export reads

HTTP.sys is the kernel driver in front of IIS. It answers broken requests itself and logs them to `%SystemRoot%\System32\LogFiles\HTTPERR`, so they never appear in the IIS logs. For a one-off review of a period:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Export-HttpSysAndCrashes.ps1 -OutDir C:\Temp -Since 2026-12-09
```

- `-Since` takes a date in the server's local time and overrides `-HoursBack` (default 168). `-NoEvents` skips the event log part.
- HTTPERR timestamps are local server time. The CSVs convert them to UTC.
- HTTPERR has no user names and no request bodies. A URL is not exported.
- Event log retention differs per server: if the System log has rolled over, older events are gone.

## 🧪 How the RDS export reads the IIS logs

| Service | Request | Meaning |
|---|---|---|
| RD Web Access | POST to `/RDWeb/Pages/<lang>/login.aspx` | 200 = rejected login, 302 = accepted login |
| RD Gateway | `/rpc/rpcproxy.dll`, `/remoteDesktopGateway/` | 401 = rejected, 200 with a user name = accepted |

- `Export-RdsIisBruteforce.ps1` looks back 168 hours by default (`-HoursBack`). CSV columns: `ip, private, requests, first_utc, last_utc, web_posts, web_200, web_302, gw_requests, gw_401, gw_200, statuses, users, possible_success, host`.
- IIS logs the user name only for accepted logins, so the accounts under attack are not visible.
- Direct RDP on port 3389 never reaches IIS. Only the Security log (event 4625) shows it.
- Accounts used by external monitoring log in successfully from many addresses with no rejected logins, so they never become candidates.

<details>
<summary><b>⚙️ All parameters</b></summary>

| Script | Parameter | Default | Meaning |
|---|---|---|---|
| Export-AttackerIps | `-OutDir` | `out` next to the script | Folder for `ips-<host>.csv` |
| | `-LogDir` | `<system drive>\inetpub\logs\LogFiles` | IIS log root |
| | `-HoursBack` | 72 | Window, 1 to 8760 |
| Export-RdsIisBruteforce | `-OutDir`, `-LogDir` | as above | Output folder for `rds-<host>.csv`, IIS log root |
| | `-HoursBack` | 168 | Window, 1 to 8760 |
| | `-MinRequests` | 1 | Only export IPs with at least this many matching requests |
| Export-HttpSysAndCrashes | `-OutDir`, `-LogDir` | `out` next to the script, `<windir>\System32\LogFiles\HTTPERR` | Output folder, HTTPERR folder |
| | `-Since` / `-HoursBack` | none / 168 | Start of the window (server local time), or hours back |
| | `-NoEvents` | off | Skip reboots, bugchecks and w3wp crashes |
| Merge-AttackerIps | `-InDir` | required | Folder with the CSVs |
| | `-BlockListPath` / `-BlockListUrl` | one is required | Local copy or raw URL of the block list |
| | `-NeverBlockPath` | `never-block.txt` next to the script | Exclusion file |
| | `-ExcludeUsersPath` | `never-block-users.txt` next to the script | Accounts whose logins mark an IP as known-good (optional) |
| | `-OutDir` | current folder | Where the result files go |
| | `-MinHits` | 1 | Minimum exploit requests per IP |
| | `-MinRdsFailures` | 20 | Minimum rejected RDS logins per IP |
| | `-MinHttpErrEvents` | 20 | Minimum not-harmless HTTPERR lines per IP for `httperr-review.csv` |
| | `-HttpErrCandidates` | off | Let HTTPERR IPs become candidates instead of review-only |
| | `-MinRangeIps` | 5 | Candidates per /16 before a range is suggested |
| | `-MaxRangeAddresses` | 8192 | Largest range that is suggested |
| | `-SmallBytes` | 600 | A 200 smaller than this is flagged `SMALL body` |
| | `-StaleHours` | 36 | Warn when a server has not written its file for this long |
| Get-IpForensics | `-CandidatesPath` | newest `results\*\new-candidates-detail.csv` | CSV or text file with the IPs |
| | `-OutDir`, `-CachePath` | folder of the input, next to the script | Output and cache location |
| | `-CacheDays` / `-NoCache` | 30 / off | Cache lifetime, or ignore the cache |
| | `-ReverseDns` | off | Also look up PTR names |

</details>

<details>
<summary><b>🩺 Troubleshooting</b></summary>

| Symptom | Likely cause | Fix |
|---|---|---|
| Merge warns a server "has not written its file" | Task stopped, or the share is unreachable | Check the task's last result, run the export by hand |
| No file on the share but the task succeeds | The computer account has no write access | Grant Modify to the group with the server accounts |
| Export stops with "IIS log folder not found" | Logs are not in the default folder | Pass `-LogDir` |
| CSV has only a header line | No matching requests in the window | Normal |
| Merge stops with "block list has no valid entries" | Wrong URL or failed download | Check the URL or proxy, or use `-BlockListPath` |
| Merge warns about missing `ok200` columns | Older export script on that server | Replace the script there |
| Merge warns a block list line cannot be parsed | Typo, for example a truncated address | Fix that line in the block list |
| Export-HttpSysAndCrashes: "HTTPERR folder not found" | HTTP.sys error logging is off or not elevated | Run elevated, or pass `-LogDir` |
| Merge warns "No never-block file" | The file is not next to the script | Create it there or pass `-NeverBlockPath` |
| A known-good IP still shows as a candidate | It is not in `never-block.txt`, or the line is malformed | Add it, and check the merge output for a parse warning |
| Forensics: "first lookups all failed" | DNS to `cymru.com` is blocked | Allow DNS resolution for `*.cymru.com` from the workstation |

</details>

## ⚠️ Limits

- The exploit and RDS exports only see what the IIS logs hold; HTTP.sys rejections are covered by the HTTPERR export. A reboot or bugcheck is a lead, not proof of an attack.
- The scripts only see what the IIS logs hold. Behind a load balancer or proxy, `c-ip` may be the proxy: check that the logs show real client addresses before trusting the output.
- The exploit markers match ASP.NET WebAdmin and NemesIIS patterns. A new variant needs a new marker. The export also matches the `nemesiis` user agent, so a high hit count means scanner activity, not necessarily exploit attempts.
- The 600-byte size rule is a heuristic. Treat a flag as a lead and a page-sized result as likely, not proven.
- Each export covers a limited window. An IP nobody reviews within that time drops out of the next export. If you review less often than every two days, raise `-HoursBack` in the scheduled task.
- A block list slows scanners down and does not fix the vulnerability. Patching, Request Filtering rules, account lockout and MFA on RD Web matter more.
- The CSVs hold public IPs, host names and RDS user names of accepted logins. Keep the share restricted.

## 📜 Disclaimer

Use these scripts only on systems you own or are authorised to monitor. They report suspicious sources, they do not prove intent. Review every candidate before it goes on a block list, because a wrong entry blocks a legitimate user. The software is provided as is, without warranty (see the license).

## 📄 License

Released under the [MIT License](LICENSE).
