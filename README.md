# Attacker IP collection for IIS and RDS servers

Four PowerShell scripts and two optional exclusion files turn the IIS logs of several web servers into a reviewed list of new attacker IPs. A person decides what goes on the block list. Nothing is pushed anywhere automatically, and no script holds a credential or needs internet access on the servers.

| File | Runs on | What it does |
|---|---|---|
| `Export-AttackerIps.ps1` | every IIS server | Finds exploit-style requests (ASP.NET WebAdmin, NemesIIS and similar markers). Writes `ips-<host>.csv` |
| `Export-RdsIisBruteforce.ps1` | every RD Web Access / RD Gateway server | Finds RDS login attempts. Writes `rds-<host>.csv` |
| `Merge-AttackerIps.ps1` | an admin workstation | Merges all CSVs, removes known-good and already-blocked IPs, writes the review files |
| `Get-IpForensics.ps1` | an admin workstation, after the merge | Looks up country, AS number and network name of the candidates (optional) |
| `never-block.txt` | next to the merge script | IPs and ranges that must never be proposed (known-good addresses) |

## How it works

1. **Export** (each server, daily): reads the IIS logs and writes one CSV of source IPs to a shared folder. Read-only on the server except for that one file.
2. **Merge** (workstation): reads all CSVs and compares them with the block list, so only IPs that are not yet on `block.txt` remain. It writes `new-candidates.txt`, `new-candidates-detail.csv`, `range-suggestions.csv` and `payload-200s.csv`.
3. **Review** (a person): checks `payload-200s.csv` first, then the candidates, then the ranges.
4. **Commit** (a person): adds the accepted IPs to `block.txt` and pushes. The next merge run sees them and stops proposing them.

## Setup

**1. Shared folder.** One folder that every server can write to and only admins can read. A task running as SYSTEM writes as the computer account (`DOMAIN\HOSTNAME$`), so grant Modify to a group that holds the server computer accounts. Do not store a username or password in a task or script.

**2. Copy the scripts** to the servers, for example `C:\Scripts\`. The RDS export is only needed on servers that run RD Web Access or RD Gateway.

**3. Test by hand** in an elevated PowerShell. Each script prints one summary line and creates its CSV. The execution policy bypass applies to that one process only.

```
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Scripts\Export-AttackerIps.ps1 -OutDir \\fileserver\ioc
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Scripts\Export-RdsIisBruteforce.ps1 -OutDir \\fileserver\ioc
```

**4. Schedule** from an elevated prompt (daily, as SYSTEM):

```
schtasks /Create /TN "IIS-Attacker-IP-Export" /SC DAILY /ST 06:30 /RU SYSTEM /RL HIGHEST /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"C:\Scripts\Export-AttackerIps.ps1\" -OutDir \"\\fileserver\ioc\""
schtasks /Create /TN "RDS-Bruteforce-Export" /SC DAILY /ST 06:35 /RU SYSTEM /RL HIGHEST /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"C:\Scripts\Export-RdsIisBruteforce.ps1\" -OutDir \"\\fileserver\ioc\""
```

**5. Prepare the workstation.** Put `Merge-AttackerIps.ps1` and `never-block.txt` in one folder and fill in `never-block.txt` first (next section).

**6. Run the merge:**

```
.\Merge-AttackerIps.ps1 -InDir \\fileserver\ioc -BlockListUrl https://raw.githubusercontent.com/sroel0fs/SYN-IP-BlockList/main/block.txt
```

Use `-BlockListPath` with a local copy instead of `-BlockListUrl` if you also want IPs you added locally but have not pushed to count as blocked. Use `-OutDir` to choose where the four result files go (default: the current folder).

## Keeping known-good IPs out: `never-block.txt`

Anything listed in `never-block.txt` is never proposed as a candidate, whatever its request count. Use it for:

- your own public NAT, proxy and VPN addresses
- authorised scanners (SOC supplier, pentest, vulnerability scanning)
- suppliers and partners that log in
- external monitoring, such as the addresses behind a monitoring account

Format: one IP or CIDR range per line, `#` starts a comment. IPv4 must be four plain decimal octets (`203.0.113.10` or `203.0.113.0/28`). IPv6 is allowed. Private ranges (10/8, 172.16/12, 192.168/16, 100.64/10, loopback, link-local) are always skipped and need no entry.

```
# Own addresses
203.0.113.10        # office NAT
# Authorised scanner
198.51.100.0/28     # SOC supplier scanner range
```

- The file is read from the script folder. Override with `-NeverBlockPath`. The merge warns if the file is missing, because then nothing is protected.
- A malformed line is reported as a warning and ignored. Truncated addresses such as `203.0.113` are rejected, not guessed.
- An excluded IP still shows in `payload-200s.csv` with `on_blocklist = never-block`, so a known-good address that sent a payload is not hidden from you.
- A suggested range that contains a never-block address is marked `CHECK before blocking`.
- `never-block.txt` is not part of this repository because it holds your own addresses. Create it next to the merge script. It is listed in `.gitignore` so it cannot be committed by accident.

### Excluding accounts: `never-block-users.txt`

Some accounts log in from many changing addresses, for example an external monitoring account. Listing every address is fragile, so the merge can also exclude by account name. Create `never-block-users.txt` next to the merge script (or pass `-ExcludeUsersPath`):

```
# One account per line, same spelling as in the IIS log, # starts a comment
svc-monitor@example.com    # external monitoring
CONTOSO\svc-monitor
```

- An IP is skipped as an RDS brute-force candidate when it has successful logins and **all** of them belong to listed accounts. Names are compared without case.
- An IP with no successful login, or with a successful login by any other account, is not affected. A listed account therefore cannot hide an attacker who also guessed a real user.
- Exploit requests (`reason = exploit`) from such an IP are still reported.
- The console summary shows `excluded accounts: n`. The file is optional and, like `never-block.txt`, is in `.gitignore`.
- Account names come from the `users` column of `rds-<host>.csv`, which holds up to five accounts per IP and only for accepted logins.

## Reading the output

Review in this order.

**1. `payload-200s.csv`**: every IP that got an HTTP 200 to an exploit request, blocked or not, because a block list does not undo an execution.

| Assessment | Meaning | Action |
|---|---|---|
| page-sized, likely rejected | The size matches a normal or error page | Confirm with the ASP.NET 1309 events at the same second if in doubt |
| SMALL body, check the server | Under `-SmallBytes` (default 600). A working payload usually returns a tiny body | Check process history, ASP.NET events and perimeter logs for that second |
| size unknown | That server runs an older export script | Replace the script there |

**2. `new-candidates-detail.csv`** (and `new-candidates.txt`, one IP per line, ready to paste): columns `ip, total_hits, hosts, first_utc, last_utc, statuses, reason, rds_failed, rds_success`.

- `reason = exploit`: at least `-MinHits` (default 1) exploit requests. A status of `400` means request validation rejected the request.
- `reason = rds-bruteforce`: at least `-MinRdsFailures` (default 20) rejected RD Web logins plus RD Gateway 401s.
- `rds_success`: successful RDS logins from the same IP. Check IPs with a value above 0 before blocking.
- Remove any IP you recognise, add the rest to `block.txt` and push.

**3. `range-suggestions.csv`**: when at least `-MinRangeIps` (default 5) candidates sit inside one /16, the smallest CIDR range that covers them is proposed, unless it exceeds `-MaxRangeAddresses` (default 8192, a /19). Ranges are suggestions only and are never written to `new-candidates.txt`. Columns include `successful_login_ips_inside` and `never_block_overlap`: a range with a value above 0 would also block an address that logged in successfully or that is on your exclusion list.

**What is skipped before the comparison:** private addresses, `never-block.txt` entries, and anything already covered by the block list (single IPs and CIDR ranges). The console summary shows how many fall in each group.

## Where do the candidates come from: `Get-IpForensics.ps1`

After a merge, `Get-IpForensics.ps1` adds the country, AS number, network name and registered prefix to the candidate IPs, so you can see which hosting providers, VPN services or ISPs the attacks come from:

```
.\Get-IpForensics.ps1                                        # newest results\<date>\new-candidates-detail.csv
.\Get-IpForensics.ps1 -CandidatesPath .\new-candidates.txt -ReverseDns
```

- Output next to the input: `ip-forensics.csv` (one row per IP, with the merge evidence), `forensics-by-asn.csv` and `forensics-by-country.csv`.
- It uses Team Cymru's IP-to-ASN service through plain DNS TXT lookups: no account, no key. **Every IP you look up is sent as a DNS query through your resolver to Team Cymru.** Do not run it on addresses you do not want to leave your network.
- Answers are cached for 30 days in `ip-forensics-cache.xml` (`-CacheDays`, `-NoCache`). IPv4 and IPv6 are supported; `-ReverseDns` also looks up the PTR name (slower).
- The country is where an address is registered, not where the attacker is. The network name is the better clue. Many candidates in one network may justify blocking the network, but check first whether a large ISP or cloud provider is behind it.

## How the RDS export reads the IIS logs

| Service | Request | Meaning |
|---|---|---|
| RD Web Access | POST to `/RDWeb/Pages/<lang>/login.aspx` | 200 = rejected login, 302 = accepted login |
| RD Gateway | `/rpc/rpcproxy.dll`, `/remoteDesktopGateway/` | 401 = rejected, 200 with a user name = accepted |

`Export-RdsIisBruteforce.ps1` looks back 168 hours by default (`-HoursBack`). Its CSV columns are `ip, private, requests, first_utc, last_utc, web_posts, web_200, web_302, gw_requests, gw_401, gw_200, statuses, users, possible_success, host`.

- IIS logs the user name only for accepted logins, so the accounts under attack are not visible.
- Direct RDP on port 3389 never reaches IIS. Only the Security log (event 4625) shows it.
- Accounts used by external monitoring log in successfully from many addresses with no rejected logins, so they never become candidates. Their addresses belong in `never-block.txt`.

## Parameters

| Script | Parameter | Default | Meaning |
|---|---|---|---|
| Export-AttackerIps | `-OutDir` | `out` next to the script | Folder for `ips-<host>.csv` |
| | `-LogDir` | `<system drive>\inetpub\logs\LogFiles` | IIS log root |
| | `-HoursBack` | 72 | Window, 1 to 8760 |
| Export-RdsIisBruteforce | `-OutDir`, `-LogDir` | as above | Output folder for `rds-<host>.csv`, IIS log root |
| | `-HoursBack` | 168 | Window, 1 to 8760 |
| | `-MinRequests` | 1 | Only export IPs with at least this many matching requests |
| Merge-AttackerIps | `-InDir` | required | Folder with the CSVs |
| | `-BlockListPath` / `-BlockListUrl` | one is required | Local copy or raw URL of the block list |
| | `-NeverBlockPath` | `never-block.txt` next to the script | Exclusion file |
| | `-ExcludeUsersPath` | `never-block-users.txt` next to the script | Accounts whose logins mark an IP as known-good (optional) |
| | `-OutDir` | current folder | Where the four result files go |
| | `-MinHits` | 1 | Minimum exploit requests per IP |
| | `-MinRdsFailures` | 20 | Minimum rejected RDS logins per IP |
| | `-MinRangeIps` | 5 | Candidates per /16 before a range is suggested |
| | `-MaxRangeAddresses` | 8192 | Largest range that is suggested |
| | `-SmallBytes` | 600 | A 200 smaller than this is flagged `SMALL body` |
| | `-StaleHours` | 36 | Warn when a server has not written its file for this long |

## Limits

- The scripts only see what the IIS logs hold. Behind a load balancer or proxy, `c-ip` may be the proxy: check that the logs show real client addresses before trusting the output.
- The exploit markers match the ASP.NET WebAdmin and NemesIIS patterns. A new variant needs a new marker. The export also matches the `nemesiis` user agent, so a high hit count means scanner activity, not necessarily exploit attempts.
- The 600-byte size rule is a heuristic from the servers seen so far. Treat a flag as a lead and a page-sized result as likely, not proven.
- Each export covers a limited window. An IP nobody reviews within that time drops out of the next export. If you review less often than every two days, raise `-HoursBack` in the scheduled task.
- A block list slows scanners down and does not fix the vulnerability. Patching, Request Filtering rules, account lockout and MFA on RD Web matter more.
- The CSVs hold public IPs, host names and RDS user names of accepted logins. Keep the share restricted.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Merge warns a server "has not written its file" | Task stopped, or the share is unreachable | Check the task's last result, run the export by hand |
| No file on the share but the task succeeds | The computer account has no write access | Grant Modify to the group with the server accounts |
| Export stops with "IIS log folder not found" | Logs are not in the default folder | Pass `-LogDir` |
| CSV has only a header line | No matching requests in the window | Normal |
| Merge stops with "block list has no valid entries" | Wrong URL or failed download | Check the URL or proxy, or use `-BlockListPath` |
| Merge warns about missing `ok200` columns | Older export script on that server | Replace the script there |
| Merge warns a block list line cannot be parsed | Typo, for example a truncated address | Fix that line in `block.txt` |
| Merge warns "No never-block file" | The file is not next to the script | Copy `never-block.txt` there or pass `-NeverBlockPath` |
| A known-good IP still shows as a candidate | It is not in `never-block.txt`, or the line is malformed | Add it, and check the merge output for a parse warning |
