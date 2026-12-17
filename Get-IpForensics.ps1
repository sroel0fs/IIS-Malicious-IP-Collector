<#
.SYNOPSIS
    Looks up where the candidate IPs come from: country, AS number, AS (network) name, prefix and registry.

.DESCRIPTION
    INTERNAL forensics helper, runs on the admin workstation after the merge. Read-only: it never changes the block
    list or the servers.

    Source: Team Cymru's IP-to-ASN mapping service, queried with plain DNS TXT lookups
    (<reversed-ip>.origin.asn.cymru.com and AS<number>.asn.cymru.com). No account, no API key, no web request.
    PRIVACY NOTE: every IP you look up is sent as a DNS query through this machine's DNS resolver and ends at Team Cymru.
    The IPs are attacker addresses taken from your logs; do not feed it addresses you do not want to leave the network.

    Input: new-candidates-detail.csv (or any CSV with an ip column, or a text file with one IP per line).
    Default: the newest results\<date>\new-candidates-detail.csv.

    Output, next to the input file (replaced on every run):
      ip-forensics.csv        one row per IP: ip, country_code, country, asn, as_name, prefix, registry, allocated,
                              reverse_dns (with -ReverseDns), plus reason, hosts, total_hits, rds_failed from the merge
      forensics-by-asn.csv    per network: number of IPs, countries, total hits and rejected logins
      forensics-by-country.csv  per country: number of IPs, number of networks, totals

    Results are cached in ip-forensics-cache.xml (default 30 days), so repeated runs only look up new IPs.

    Reading the result: country and AS describe where the address is registered or announced, not who the attacker is.
    VPNs, proxies and rented servers make the country unreliable; the AS name (a hosting company, a VPN provider, an
    ISP) is the more useful clue. Many IPs in one AS suggest blocking that network instead of single addresses, but
    check the AS name first: a large ISP or cloud provider also carries normal users.

.PARAMETER CandidatesPath
    CSV or text file with the IPs. Default: newest results\*\new-candidates-detail.csv

.PARAMETER OutDir
    Where the three output files go. Default: the folder of the input file.

.PARAMETER ReverseDns
    Also look up the reverse DNS name of every IP (slower, an unanswered lookup can take a few seconds).

.PARAMETER CacheDays
    How long a cached answer is used, 1-365. Default 30. Use -NoCache to ignore the cache.

.EXAMPLE
    .\Get-IpForensics.ps1
.EXAMPLE
    .\Get-IpForensics.ps1 -CandidatesPath .\results\2026-12-17\new-candidates.txt -ReverseDns
#>
[CmdletBinding()]
param(
    [string]$CandidatesPath,
    [string]$OutDir,
    [string]$CachePath,
    [ValidateRange(1, 365)][int]$CacheDays = 30,
    [switch]$NoCache,
    [switch]$ReverseDns
)

$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $CachePath) { $CachePath = Join-Path $here 'ip-forensics-cache.xml' }
if (-not (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)) { throw 'Resolve-DnsName is not available on this machine.' }

if (-not $CandidatesPath) {
    $latest = Get-ChildItem -LiteralPath (Join-Path $here 'results') -Recurse -Filter 'new-candidates-detail.csv' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
    if (-not $latest) { throw 'No new-candidates-detail.csv found under results\. Run the merge first or give -CandidatesPath.' }
    $CandidatesPath = $latest.FullName
}
if (-not (Test-Path -LiteralPath $CandidatesPath)) { throw "Input not found: $CandidatesPath" }
if (-not $OutDir) { $OutDir = Split-Path -Parent (Resolve-Path -LiteralPath $CandidatesPath).Path }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

# ---- input
$info = @{}   # ip -> merge evidence
if ($CandidatesPath -like '*.csv') {
    foreach ($r in (Import-Csv -LiteralPath $CandidatesPath)) { if ($r.ip) { $info[$r.ip.Trim()] = $r } }
}
else {
    foreach ($l in (Get-Content -LiteralPath $CandidatesPath)) { $t = ($l -replace '#.*$', '').Trim(); if ($t) { $info[$t] = $null } }
}
$ips = @($info.Keys | Where-Object { $o = $null; [System.Net.IPAddress]::TryParse($_, [ref]$o) } | Sort-Object { [System.Net.IPAddress]::Parse($_).GetAddressBytes() -join '.' })
if ($ips.Count -eq 0) { throw "No valid IP addresses in $CandidatesPath" }

# ---- cache
$cache = @{}
if (-not $NoCache -and (Test-Path -LiteralPath $CachePath)) { try { $cache = Import-Clixml -LiteralPath $CachePath } catch { $cache = @{} } }
if ($cache -isnot [hashtable]) { $cache = @{} }

# ---- Team Cymru DNS lookups
function Get-Txt([string]$name) {
    try {
        $rec = Resolve-DnsName -Name $name -Type TXT -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'TXT' } | Select-Object -First 1
        if ($rec) { return ($rec.Strings -join '') }
    }
    catch { if ($_.FullyQualifiedErrorId -notlike 'DNS_ERROR_RCODE_NAME_ERROR*' -and $_.Exception.Message -notmatch 'does not exist|name error|DNS name does not exist') { throw } }
    return $null
}
function Get-OriginName([System.Net.IPAddress]$ip) {
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 4) { return ('{0}.{1}.{2}.{3}.origin.asn.cymru.com' -f $b[3], $b[2], $b[1], $b[0]) }
    $hex = ($b | ForEach-Object { $_.ToString('x2') }) -join ''
    $nib = $hex.ToCharArray(); [array]::Reverse($nib)
    return (($nib -join '.') + '.origin6.asn.cymru.com')
}
function Get-CountryName([string]$cc) {
    if ($cc -notmatch '^[A-Za-z]{2}$') { return $cc }
    try { return ([System.Globalization.RegionInfo]::new($cc.ToUpper())).EnglishName } catch { return $cc }
}
$asNames = @{}
function Get-AsName([string]$asn) {
    if (-not $asNames.ContainsKey($asn)) {
        $t = Get-Txt ("AS{0}.asn.cymru.com" -f $asn)
        $asNames[$asn] = if ($t) { (($t -split '\|', 5)[4]).Trim() } else { '' }
    }
    return $asNames[$asn]
}

$results = New-Object System.Collections.Generic.List[object]
$new = 0; $fromCache = 0; $failed = 0; $consecutiveFail = 0
$i = 0
foreach ($ip in $ips) {
    $i++
    $rec = $null
    if ($cache.ContainsKey($ip) -and ((Get-Date) - $cache[$ip].looked_up).TotalDays -lt $CacheDays -and ($cache[$ip].reverse_dns -or -not $ReverseDns)) { $rec = $cache[$ip]; $fromCache++ }
    else {
        Write-Progress -Activity 'Looking up IPs (Team Cymru DNS)' -Status ("{0} of {1}: {2}" -f $i, $ips.Count, $ip) -PercentComplete (100 * $i / $ips.Count)
        try {
            $txt = Get-Txt (Get-OriginName ([System.Net.IPAddress]::Parse($ip)))
            if ($txt) {
                $p = $txt -split '\|' | ForEach-Object { $_.Trim() }
                $asnList = @($p[0] -split '\s+' | Where-Object { $_ })
                $first = $asnList[0]
                $rec = @{
                    cc = $p[2]; country = (Get-CountryName $p[2]); asn = (($asnList | ForEach-Object { "AS$_" }) -join ' ')
                    as_name = (Get-AsName $first); prefix = $p[1]; registry = $p[3]; allocated = $p[4]; reverse_dns = ''; looked_up = (Get-Date)
                }
            }
            else { $rec = @{ cc = ''; country = 'unknown'; asn = ''; as_name = 'not announced / no data'; prefix = ''; registry = ''; allocated = ''; reverse_dns = ''; looked_up = (Get-Date) } }
            if ($ReverseDns) {
                try { $rec.reverse_dns = ((Resolve-DnsName -Name $ip -Type PTR -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'PTR' } | Select-Object -First 1).NameHost) } catch { $rec.reverse_dns = '' }
                if (-not $rec.reverse_dns) { $rec.reverse_dns = '' }
            }
            $cache[$ip] = $rec; $new++; $consecutiveFail = 0
        }
        catch {
            $failed++; $consecutiveFail++
            $rec = @{ cc = ''; country = 'lookup failed'; asn = ''; as_name = $_.Exception.Message; prefix = ''; registry = ''; allocated = ''; reverse_dns = ''; looked_up = (Get-Date) }
            if ($consecutiveFail -ge 5 -and $new -eq 0 -and $fromCache -eq 0) { Write-Progress -Activity 'Looking up IPs' -Completed; throw "The first lookups all failed ($($_.Exception.Message)). Check that this machine can resolve names under cymru.com (DNS, firewall)." }
        }
    }
    $e = $info[$ip]
    $results.Add([pscustomobject][ordered]@{
            ip = $ip; country_code = $rec.cc; country = $rec.country; asn = $rec.asn; as_name = $rec.as_name
            prefix = $rec.prefix; registry = $rec.registry; allocated = $rec.allocated; reverse_dns = $rec.reverse_dns
            reason = $(if ($e) { $e.reason } else { '' }); hosts = $(if ($e) { $e.hosts } else { '' })
            total_hits = $(if ($e -and $e.total_hits) { [int]$e.total_hits } else { 0 }); rds_failed = $(if ($e -and $e.rds_failed) { [int]$e.rds_failed } else { 0 })
        })
}
Write-Progress -Activity 'Looking up IPs' -Completed
if (-not $NoCache) { try { $cache | Export-Clixml -LiteralPath $CachePath } catch { Write-Warning "Could not write the cache: $($_.Exception.Message)" } }

# ---- output files
$csvIp = Join-Path $OutDir 'ip-forensics.csv'
$results | Export-Csv -LiteralPath $csvIp -NoTypeInformation -Encoding UTF8

$byAsn = @($results | Where-Object { $_.asn } | Group-Object asn, as_name | ForEach-Object {
        $g = $_.Group
        [pscustomobject][ordered]@{
            asn = $g[0].asn; as_name = $g[0].as_name; ips = $g.Count; countries = (($g.country_code | Sort-Object -Unique) -join ' ')
            total_hits = ($g | Measure-Object total_hits -Sum).Sum; rds_failed = ($g | Measure-Object rds_failed -Sum).Sum
            example_prefix = $g[0].prefix
        }
    } | Sort-Object @{ Expression = 'ips'; Descending = $true }, @{ Expression = 'rds_failed'; Descending = $true })
$byAsn | Export-Csv -LiteralPath (Join-Path $OutDir 'forensics-by-asn.csv') -NoTypeInformation -Encoding UTF8

$byCountry = @($results | Group-Object country_code, country | ForEach-Object {
        $g = $_.Group
        [pscustomobject][ordered]@{
            country_code = $g[0].country_code; country = $g[0].country; ips = $g.Count; networks = @($g.asn | Where-Object { $_ } | Sort-Object -Unique).Count
            total_hits = ($g | Measure-Object total_hits -Sum).Sum; rds_failed = ($g | Measure-Object rds_failed -Sum).Sum
        }
    } | Sort-Object @{ Expression = 'ips'; Descending = $true }, @{ Expression = 'rds_failed'; Descending = $true })
$byCountry | Export-Csv -LiteralPath (Join-Path $OutDir 'forensics-by-country.csv') -NoTypeInformation -Encoding UTF8

# ---- screen summary
Write-Host ("{0} IP(s): {1} looked up, {2} from cache, {3} failed. Input: {4}" -f $ips.Count, $new, $fromCache, $failed, $CandidatesPath)
Write-Host ''
Write-Host 'Top countries:'
$byCountry | Select-Object -First 10 | Format-Table country_code, country, ips, networks, rds_failed, total_hits -AutoSize | Out-String -Width 200 | Write-Host
Write-Host 'Top networks (AS):'
$byAsn | Select-Object -First 10 | Format-Table asn, as_name, ips, countries, rds_failed, total_hits -AutoSize | Out-String -Width 200 | Write-Host
Write-Host ("Written to {0}: ip-forensics.csv, forensics-by-asn.csv, forensics-by-country.csv" -f $OutDir)
if ($failed -gt 0) { Write-Warning "$failed lookup(s) failed (marked 'lookup failed' in the CSV). Run again to retry them; failures are not cached." }
