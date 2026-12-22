<#
.SYNOPSIS
    Merges the ips-<host>.csv files from all servers and lists the IPs that are not yet on your block list.

.DESCRIPTION
    Run this on an admin workstation, not on the web servers. Read-only, except for the two output files.
    It never changes the block list. You review new-candidates.txt and add the IPs yourself.

    Skipped before the comparison:
      - private, loopback and link-local addresses (always)
      - anything covered by the never-block file (authorised scanners, suppliers, your own NAT or proxy addresses)
      - anything already covered by the block list, including CIDR ranges

    Output (replaced on every run):
      new-candidates.txt         one IP per line, ready to paste into the block list
      new-candidates-detail.csv  ip,total_hits,hosts,first_utc,last_utc,statuses
      payload-200s.csv           every IP that got an HTTP 200 to a payload request, blocked or not, with the
                                 response sizes and an assessment. A block list does not undo an execution, so
                                 this list is separate from the candidates.

.PARAMETER InDir
    Folder with the ips-*.csv files written by Export-AttackerIps.ps1.

.PARAMETER BlockListPath
    Local copy of the block list. Use this or -BlockListUrl.

.PARAMETER BlockListUrl
    Raw URL of the block list (for example a raw.githubusercontent.com link). Use this or -BlockListPath.

.PARAMETER NeverBlockPath
    One IP or CIDR range per line, # starts a comment. Default: never-block.txt next to this script.

.PARAMETER OutDir
    Where the two output files go. Default: current folder.

.PARAMETER MinHits
    Ignore IPs with fewer total payload requests than this. Default 1.

.PARAMETER StaleHours
    Warn when a server has not written its file for this many hours. Default 36.

.PARAMETER SmallBytes
    A 200 response smaller than this many bytes is flagged "SMALL body" in payload-200s.csv. Default 600.
    This is a heuristic: a working payload returns a tiny body, a rejected one is usually answered with a full
    page. Always confirm a flagged IP on the server (ASP.NET events and process history at the same second).

.PARAMETER MinRdsFailures
    RDS brute force: an IP becomes a candidate when it got at least this many rejected logins in the rds-*.csv
    files (written by Export-RdsIisBruteforce.ps1): rejected RD Web logins (web_200) plus RD Gateway 401s.
    Default 20. A real user rarely has more than a few rejected logins in a week; check your own data before lowering it.
    IPs that also had a successful login are marked in the detail file (rds_success) so you can check them first.

.PARAMETER MinRangeIps
    Range suggestions: when at least this many candidates fall inside one /16, range-suggestions.csv proposes the
    smallest CIDR range that covers them. Default 5. A range is only a suggestion and is NEVER written to
    new-candidates.txt. Ranges that contain an IP with a successful RDS login or a never-block entry are marked.

.PARAMETER ExcludeUsersPath
    Optional. One account name per line, # starts a comment (case-insensitive, same spelling as in the IIS log,
    for example DOMAIN\user or user@domain). Default: never-block-users.txt next to this script.
    An IP whose successful RDS logins ALL belong to listed accounts (for example an external monitoring account)
    is never proposed as an RDS brute-force candidate, whatever its address. Exploit requests from that IP are still
    reported. An IP with no successful login, or with a login by any other account, is not affected.

.PARAMETER MinHttpErrEvents
    HTTP.sys errors: an IP becomes a candidate when the httperr-*.csv files (written by Export-HttpSysAndCrashes.ps1)
    hold at least this many HTTPERR lines for it that are not harmless (the 'bad' column: malformed requests, bad
    verbs, oversized headers, slow-connection timers; idle keep-alive timeouts are not counted). Default 20.
    The events-*.csv files (unexpected reboots, bugchecks, w3wp crashes) are combined into server-events.csv.

.PARAMETER HttpErrCandidates
    By default HTTPERR data does NOT create candidates: HTTPERR also holds legitimate clients. IPs at or above
    -MinHttpErrEvents are written to httperr-review.csv for a manual look instead. With this switch they become
    candidates (reason httperr) like the other sources.

.PARAMETER MaxRangeAddresses
    Skip a range suggestion when the covering range has more addresses than this. Default 8192 (a /19).

.EXAMPLE
    .\Merge-AttackerIps.ps1 -InDir \\fileserver\ioc -BlockListUrl https://raw.githubusercontent.com/<owner>/<repo>/main/block.txt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InDir,
    [string]$BlockListPath,
    [string]$BlockListUrl,
    [string]$NeverBlockPath = $(if ($PSScriptRoot) { Join-Path $PSScriptRoot 'never-block.txt' } else { Join-Path (Get-Location).Path 'never-block.txt' }),
    [string]$OutDir = (Get-Location).Path,
    [ValidateRange(1, 1000000)][int]$MinHits = 1,
    [ValidateRange(1, 8760)][int]$StaleHours = 36,
    [ValidateRange(1, 1000000)][int]$SmallBytes = 600,
    [ValidateRange(1, 1000000)][int]$MinHttpErrEvents = 20,
    [switch]$HttpErrCandidates,
    [ValidateRange(1, 1000000)][int]$MinRdsFailures = 20,
    [ValidateRange(2, 1000000)][int]$MinRangeIps = 5,
    [ValidateRange(2, 65536)][int]$MaxRangeAddresses = 8192,
    [string]$ExcludeUsersPath = $(if ($PSScriptRoot) { Join-Path $PSScriptRoot 'never-block-users.txt' } else { Join-Path (Get-Location).Path 'never-block-users.txt' })
)

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

# Strict address parser. [IPAddress]::TryParse accepts short forms (a truncated address such as "10.1.1" becomes 10.1.0.1) and octal
# (an octet with a leading zero is read as octal), so IPv4 must be four plain decimal octets. Returns $null when invalid.
function ConvertTo-StrictIp([string]$text) {
    $ip = $null
    if ($text -match '^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$') {
        if ([System.Net.IPAddress]::TryParse($text, [ref]$ip)) { return $ip }
    }
    elseif ($text -match '^::ffff:(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$') {
        if ([System.Net.IPAddress]::TryParse($text, [ref]$ip)) { return $ip }
    }
    elseif ($text.Contains(':') -and -not $text.Contains('.')) {
        if ([System.Net.IPAddress]::TryParse($text, [ref]$ip)) { return $ip }
    }
    return $null
}

function Test-InNet([byte[]]$ip, [byte[]]$net, [int]$prefix) {
    if ($ip.Length -ne $net.Length) { return $false }
    $full = [int][math]::Floor($prefix / 8); $rem = $prefix % 8
    for ($i = 0; $i -lt $full; $i++) { if ($ip[$i] -ne $net[$i]) { return $false } }
    if ($rem -gt 0) {
        $mask = (0xFF -shl (8 - $rem)) -band 0xFF
        if (($ip[$full] -band $mask) -ne ($net[$full] -band $mask)) { return $false }
    }
    return $true
}

$script:private = foreach ($c in '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10') {
    $a, $p = $c.Split('/')
    [pscustomobject]@{ Net = [System.Net.IPAddress]::Parse($a).GetAddressBytes(); Prefix = [int]$p }
}
function Test-Private([System.Net.IPAddress]$addr) {
    $b = $addr.GetAddressBytes()
    foreach ($n in $script:private) { if (Test-InNet $b $n.Net $n.Prefix) { return $true } }
    return $false
}
function Test-InList([byte[]]$bytes, $list) {
    foreach ($n in $list) { if (Test-InNet $bytes $n.Bytes $n.Prefix) { return $true } }
    return $false
}

# Parses lines of "IP" or "IP/prefix" with # comments. Returns the entries and the lines it could not parse.
function Read-NetList([string[]]$lines) {
    $out = New-Object System.Collections.Generic.List[object]
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($raw in $lines) {
        $l = ($raw -replace '#.*$', '').Trim()
        if (-not $l) { continue }
        $a, $p = $l -split '/', 2
        $a = $a.Trim()
        $ip = ConvertTo-StrictIp $a
        if ($null -eq $ip) { $bad.Add($l); continue }
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        $bytes = $ip.GetAddressBytes()
        $max = $bytes.Length * 8
        $pre = $max
        if ($null -ne $p) {
            $pre = 0
            if (-not [int]::TryParse($p.Trim(), [ref]$pre) -or $pre -lt 0 -or $pre -gt $max) { $bad.Add($l); continue }
        }
        $out.Add([pscustomobject]@{ Bytes = $bytes; Prefix = $pre; Text = $l })
    }
    return [pscustomobject]@{ List = $out; Bad = $bad }
}

# ---- block list
if ($BlockListPath -and $BlockListUrl) { throw 'Use either -BlockListPath or -BlockListUrl, not both.' }
if (-not $BlockListPath -and -not $BlockListUrl) { throw 'Give -BlockListPath or -BlockListUrl.' }
if ($BlockListUrl) {
    $resp = Invoke-WebRequest -Uri $BlockListUrl -UseBasicParsing
    $content = $resp.Content
    if ($content -is [byte[]]) { $content = [System.Text.Encoding]::UTF8.GetString($content) }
    $blockLines = [string[]]($content -split "`r?`n")
}
else {
    $blockLines = [string[]](Get-Content -LiteralPath $BlockListPath)
}
$block = Read-NetList $blockLines
if ($block.List.Count -eq 0) { throw 'The block list has no valid entries. Refusing to continue (wrong URL or failed download?).' }
if ($block.Bad.Count -gt 0) { Write-Warning ("Block list: {0} line(s) could not be parsed: {1}" -f $block.Bad.Count, (($block.Bad | Select-Object -First 10) -join ' ; ')) }

# ---- never-block list
$never = [pscustomobject]@{ List = (New-Object System.Collections.Generic.List[object]); Bad = @() }
if (Test-Path -LiteralPath $NeverBlockPath) {
    $never = Read-NetList ([string[]](Get-Content -LiteralPath $NeverBlockPath))
    if ($never.Bad.Count -gt 0) { Write-Warning ("Never-block file: {0} line(s) could not be parsed: {1}" -f $never.Bad.Count, (($never.Bad | Select-Object -First 10) -join ' ; ')) }
}
else {
    Write-Warning "No never-block file at $NeverBlockPath. Authorised scanners and supplier addresses are not protected."
}

# ---- excluded accounts (optional)
$excludeUsers = @{}
if (Test-Path -LiteralPath $ExcludeUsersPath) {
    foreach ($raw in (Get-Content -LiteralPath $ExcludeUsersPath)) {
        $u = ($raw -replace '#.*$', '').Trim().ToLowerInvariant()
        if ($u) { $excludeUsers[$u] = $true }
    }
}

# ---- reports from the servers
$files = @(Get-ChildItem -LiteralPath $InDir -Filter 'ips-*.csv' -File)
if ($files.Count -eq 0) { throw "No ips-*.csv files found in $InDir" }
$agg = @{}
$reporters = @()
foreach ($f in $files) {
    $age = [int]((Get-Date) - $f.LastWriteTime).TotalHours
    $name = $f.BaseName -replace '^ips-', ''
    $reporters += ('{0} ({1}h old)' -f $name, $age)
    if ($age -gt $StaleHours) { Write-Warning ("{0} has not written its file for {1} hours: is the scheduled task still running?" -f $name, $age) }
    $rows = @(Import-Csv -LiteralPath $f.FullName)
    if ($rows.Count -gt 0 -and -not ($rows[0].PSObject.Properties.Name -contains 'ip')) { Write-Warning "$($f.Name): no 'ip' column, skipped"; continue }
    $hasOk = ($rows.Count -eq 0) -or ($rows[0].PSObject.Properties.Name -contains 'ok200')
    if (-not $hasOk) { Write-Warning "$($f.Name) has no ok200/sizes200 columns: run the newer Export-AttackerIps.ps1 on $name to get response sizes." }
    foreach ($r in $rows) {
        if (-not $r.ip) { continue }
        $k = $r.ip.Trim()
        $hits = 0
        [void][int]::TryParse([string]$r.hits, [ref]$hits)
        $ok = 0
        if ($hasOk) { [void][int]::TryParse([string]$r.ok200, [ref]$ok) }
        $h = if ($r.host) { $r.host } else { $name }
        if (-not $agg.ContainsKey($k)) { $agg[$k] = [pscustomobject]@{ Hits = 0; First = $r.first_utc; Last = $r.last_utc; Hosts = @{}; St = @{}; Ok = 0; Sz = @{}; NoSize = $false } }
        $e = $agg[$k]
        $e.Hits += $hits
        $e.Ok += $ok
        foreach ($z in ([string]$r.sizes200 -split '\|')) { if ($z -match '^\d+$') { $e.Sz[$z] = $true } }
        if (-not $hasOk -and ([string]$r.statuses -split '\|') -contains '200') { $e.NoSize = $true }
        if ($r.first_utc -and [string]::CompareOrdinal($r.first_utc, $e.First) -lt 0) { $e.First = $r.first_utc }
        if ($r.last_utc -and [string]::CompareOrdinal($r.last_utc, $e.Last) -gt 0) { $e.Last = $r.last_utc }
        $e.Hosts[$h] = $true
        foreach ($s in ([string]$r.statuses -split '\|')) { if ($s) { $e.St[$s] = $true } }
    }
}

# ---- RDS brute-force reports (optional): rds-<host>.csv
$rds = @{}
foreach ($f in @(Get-ChildItem -LiteralPath $InDir -Filter 'rds-*.csv' -File)) {
    $age = [int]((Get-Date) - $f.LastWriteTime).TotalHours
    $name = $f.BaseName -replace '^rds-', ''
    $reporters += ('{0} RDS ({1}h old)' -f $name, $age)
    if ($age -gt $StaleHours) { Write-Warning ("{0} has not written its RDS file for {1} hours: is the scheduled task still running?" -f $name, $age) }
    $rows = @(Import-Csv -LiteralPath $f.FullName)
    if ($rows.Count -gt 0) {
        $cols = $rows[0].PSObject.Properties.Name
        if (@('ip', 'web_200', 'web_302', 'gw_401', 'gw_200') | Where-Object { $cols -notcontains $_ }) { Write-Warning "$($f.Name): expected RDS columns missing, skipped"; continue }
    }
    foreach ($r in $rows) {
        if (-not $r.ip) { continue }
        $k = $r.ip.Trim()
        $v = @(0, 0, 0, 0)
        $i = 0
        foreach ($c in 'web_200', 'gw_401', 'web_302', 'gw_200') { $n = 0; [void][int]::TryParse([string]$r.$c, [ref]$n); $v[$i] = $n; $i++ }
        $h = if ($r.host) { $r.host } else { $name }
        if (-not $rds.ContainsKey($k)) { $rds[$k] = [pscustomobject]@{ Fail = 0; Ok = 0; First = $r.first_utc; Last = $r.last_utc; Hosts = @{}; Users = @{} } }
        $x = $rds[$k]
        foreach ($uu in ([string]$r.users -split ';')) { $uu = $uu.Trim().ToLowerInvariant(); if ($uu) { $x.Users[$uu] = $true } }
        $x.Fail += $v[0] + $v[1]
        $x.Ok += $v[2] + $v[3]
        if ($r.first_utc -and [string]::CompareOrdinal($r.first_utc, $x.First) -lt 0) { $x.First = $r.first_utc }
        if ($r.last_utc -and [string]::CompareOrdinal($r.last_utc, $x.Last) -gt 0) { $x.Last = $r.last_utc }
        $x.Hosts[$h] = $true
    }
}

# ---- HTTP.sys error reports (optional): httperr-<host>.csv
$he = @{}
foreach ($f in @(Get-ChildItem -LiteralPath $InDir -Filter 'httperr-*.csv' -File)) {
    $age = [int]((Get-Date) - $f.LastWriteTime).TotalHours
    $name = $f.BaseName -replace '^httperr-', ''
    $reporters += ('{0} HTTPERR ({1}h old)' -f $name, $age)
    if ($age -gt $StaleHours) { Write-Warning ("{0} has not written its HTTPERR file for {1} hours: is the scheduled task still running?" -f $name, $age) }
    $rows = @(Import-Csv -LiteralPath $f.FullName)
    if ($rows.Count -gt 0) {
        $cols = $rows[0].PSObject.Properties.Name
        if (@('ip', 'events', 'bad') | Where-Object { $cols -notcontains $_ }) { Write-Warning "$($f.Name): expected HTTPERR columns missing, skipped"; continue }
    }
    foreach ($r in $rows) {
        if (-not $r.ip) { continue }
        $k = $r.ip.Trim()
        $bad = 0; [void][int]::TryParse([string]$r.bad, [ref]$bad)
        $h = if ($r.host) { $r.host } else { $name }
        if (-not $he.ContainsKey($k)) { $he[$k] = [pscustomobject]@{ Bad = 0; First = $r.first_utc; Last = $r.last_utc; Hosts = @{} } }
        $x = $he[$k]
        $x.Bad += $bad
        if ($r.first_utc -and [string]::CompareOrdinal($r.first_utc, $x.First) -lt 0) { $x.First = $r.first_utc }
        if ($r.last_utc -and [string]::CompareOrdinal($r.last_utc, $x.Last) -gt 0) { $x.Last = $r.last_utc }
        $x.Hosts[$h] = $true
    }
}

# ---- reboots, bugchecks, worker crashes (optional): events-<host>.csv -> server-events.csv
$evRows = New-Object System.Collections.Generic.List[object]
foreach ($f in @(Get-ChildItem -LiteralPath $InDir -Filter 'events-*.csv' -File)) {
    $age = [int]((Get-Date) - $f.LastWriteTime).TotalHours
    if ($age -gt $StaleHours) { Write-Warning ("{0} has not been updated for {1} hours: is the HTTP.sys export task still running?" -f $f.Name, $age) }
    foreach ($r in @(Import-Csv -LiteralPath $f.FullName)) { if ($r.time_utc) { $evRows.Add($r) } }
}

# ---- compare
$cand = New-Object System.Collections.Generic.List[object]
$twoHundreds = New-Object System.Collections.Generic.List[object]
$httpReview = New-Object System.Collections.Generic.List[object]
$nPriv = 0; $nNever = 0; $nBlocked = 0; $nLow = 0; $nInvalid = 0; $nUserEx = 0
foreach ($k in @(@($agg.Keys) + @($rds.Keys) + @($he.Keys) | Select-Object -Unique)) {
    $ipo = ConvertTo-StrictIp $k
    if ($null -eq $ipo) { $nInvalid++; continue }
    if ($ipo.IsIPv4MappedToIPv6) { $ipo = $ipo.MapToIPv4() }
    $bytes = $ipo.GetAddressBytes()
    if (Test-Private $ipo) { $nPriv++; continue }
    $e = $agg[$k]
    if ($null -eq $e) { $e = [pscustomobject]@{ Hits = 0; First = $null; Last = $null; Hosts = @{}; St = @{}; Ok = 0; Sz = @{}; NoSize = $false } }
    $x = $rds[$k]
    $rFail = if ($x) { $x.Fail } else { 0 }
    $rOk = if ($x) { $x.Ok } else { 0 }
    $isExploit = ($e.Hits -ge $MinHits)
    $isRds = ($rFail -ge $MinRdsFailures)
    $hx = $he[$k]
    $hBad = if ($hx) { $hx.Bad } else { 0 }
    $isHttp = ($hBad -ge $MinHttpErrEvents)
    # every successful login from this IP belongs to an excluded account (e.g. external monitoring)
    if ($isRds -and $x -and $x.Users.Count -gt 0 -and @($x.Users.Keys | Where-Object { -not $excludeUsers.ContainsKey($_) }).Count -eq 0) { $isRds = $false; $nUserEx++ }
    $hostsAll = @{}
    foreach ($hk in $e.Hosts.Keys) { $hostsAll[$hk] = $true }
    if ($x) { foreach ($hk in $x.Hosts.Keys) { $hostsAll[$hk] = $true } }
    if ($hx) { foreach ($hk in $hx.Hosts.Keys) { $hostsAll[$hk] = $true } }
    $first = $e.First; $last = $e.Last
    if ($x) {
        if (-not $first -or ($x.First -and [string]::CompareOrdinal($x.First, $first) -lt 0)) { $first = $x.First }
        if (-not $last -or ($x.Last -and [string]::CompareOrdinal($x.Last, $last) -gt 0)) { $last = $x.Last }
    }
    $isNever = Test-InList $bytes $never.List
    $isBlocked = Test-InList $bytes $block.List
    # Every IP that got a 200 is reported, whether it is blocked or not: a block list does not undo an execution.
    if ($e.Ok -gt 0 -or $e.St.ContainsKey('200') -or $e.NoSize) {
        $sizes = @($e.Sz.Keys | Sort-Object { [int]$_ })
        $small = @($sizes | Where-Object { [int]$_ -lt $SmallBytes })
        $assess = if ($sizes.Count -eq 0) { 'size unknown, check the server' }
        elseif ($small.Count -gt 0) { 'SMALL body, check the server' }
        else { 'page-sized, likely rejected (confirm with ASP.NET events)' }
        $twoHundreds.Add([pscustomobject]@{
                Ip = $ipo.ToString(); SortKey = (($bytes | ForEach-Object { $_.ToString('x2') }) -join ''); Hosts = (($e.Hosts.Keys | Sort-Object) -join ' ')
                Ok = $e.Ok; Sizes = ($sizes -join '|'); Assess = $assess; List = $(if ($isBlocked) { 'blocked' } elseif ($isNever) { 'never-block' } else { 'not blocked' })
                First = $e.First; Last = $e.Last
            })
    }
    if ($isNever) { $nNever++; continue }
    if ($isBlocked) { $nBlocked++; continue }
    if ($isHttp -and -not $HttpErrCandidates) { $httpReview.Add([pscustomobject]@{ Ip = $ipo.ToString(); SortKey = (($bytes | ForEach-Object { $_.ToString('x2') }) -join ''); Bad = $hBad; Hosts = (($hx.Hosts.Keys | Sort-Object) -join ' '); First = $hx.First; Last = $hx.Last }); $isHttp = $false }
    if (-not $isExploit -and -not $isRds -and -not $isHttp) { $nLow++; continue }
    $reason = (@(if ($isExploit) { 'exploit' }; if ($isRds) { 'rds-bruteforce' }; if ($isHttp) { 'httperr' }) -join '+')
    if ($hx) {
        if (-not $first -or ($hx.First -and [string]::CompareOrdinal($hx.First, $first) -lt 0)) { $first = $hx.First }
        if (-not $last -or ($hx.Last -and [string]::CompareOrdinal($hx.Last, $last) -gt 0)) { $last = $hx.Last }
    }
    $cand.Add([pscustomobject]@{
            Ip = $ipo.ToString(); SortKey = (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
            Hits = $e.Hits; Hosts = (($hostsAll.Keys | Sort-Object) -join ' '); First = $first; Last = $last
            Statuses = (($e.St.Keys | Sort-Object) -join '|')
            Reason = $reason; RdsFail = $rFail; RdsOk = $rOk; HttpBad = $hBad
        })
}
$sorted = @($cand | Sort-Object SortKey)

# ---- range suggestions: many candidates inside one /16 -> the smallest CIDR range that covers them all
function ConvertTo-Dotted([long]$n) { return ('{0}.{1}.{2}.{3}' -f [math]::Floor($n / 16777216), ([math]::Floor($n / 65536) % 256), ([math]::Floor($n / 256) % 256), ($n % 256)) }
$groups = @{}
foreach ($c in $sorted) {
    $b = [System.Net.IPAddress]::Parse($c.Ip).GetAddressBytes()
    if ($b.Length -ne 4) { continue }
    $gk = '{0}.{1}' -f $b[0], $b[1]
    if (-not $groups.ContainsKey($gk)) { $groups[$gk] = New-Object System.Collections.Generic.List[object] }
    $groups[$gk].Add([pscustomobject]@{ Cand = $c; Num = ([long]$b[0] * 16777216 + [long]$b[1] * 65536 + [long]$b[2] * 256 + [long]$b[3]) })
}
$okIps = @($rds.GetEnumerator() | Where-Object { $_.Value.Ok -gt 0 } | ForEach-Object { $_.Key })
$ranges = New-Object System.Collections.Generic.List[object]
foreach ($gk in $groups.Keys) {
    $g = $groups[$gk]
    if ($g.Count -lt $MinRangeIps) { continue }
    $min = ($g | Measure-Object Num -Minimum).Minimum
    $max = ($g | Measure-Object Num -Maximum).Maximum
    $x = [long]$min -bxor [long]$max
    $bits = 0
    while ($x -gt 0) { $x = [long][math]::Floor($x / 2); $bits++ }
    $size = [long][math]::Pow(2, $bits)
    if ($size -gt $MaxRangeAddresses) { continue }   # covering range too wide to be a sensible suggestion
    $net = [long]$min - ([long]$min % $size)
    $netBytes = [byte[]]@([math]::Floor($net / 16777216), ([math]::Floor($net / 65536) % 256), ([math]::Floor($net / 256) % 256), ($net % 256))
    $prefix = 32 - $bits
    # safety check: successful logins and never-block entries that sit inside the range
    $inside = New-Object System.Collections.Generic.List[string]
    foreach ($oi in $okIps) {
        $o = ConvertTo-StrictIp $oi
        if ($o -and (Test-InNet $o.GetAddressBytes() $netBytes $prefix)) { $inside.Add($oi) }
    }
    $nvr = @($never.List | Where-Object { $_.Bytes.Length -eq 4 -and (Test-InNet $netBytes $_.Bytes $_.Prefix) -or ($_.Bytes.Length -eq 4 -and (Test-InNet $_.Bytes $netBytes $prefix)) }).Count
    $ranges.Add([pscustomobject]@{
            Cidr = ('{0}/{1}' -f (ConvertTo-Dotted $net), $prefix); Ips = $g.Count
            RdsFail = ($g | ForEach-Object { $_.Cand.RdsFail } | Measure-Object -Sum).Sum
            Hits = ($g | ForEach-Object { $_.Cand.Hits } | Measure-Object -Sum).Sum
            Size = $size; Success = $inside.Count; Examples = (($inside | Select-Object -First 3) -join ';'); Never = $nvr
        })
}
$ranges = @($ranges | Sort-Object @{ Expression = { $_.RdsFail + $_.Hits }; Descending = $true })

# ---- output
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$utf8 = New-Object System.Text.UTF8Encoding($false)
$txt = Join-Path $OutDir 'new-candidates.txt'
$csv = Join-Path $OutDir 'new-candidates-detail.csv'
[System.IO.File]::WriteAllLines($txt, [string[]]@($sorted | ForEach-Object { $_.Ip }), $utf8)
$detail = @('ip,total_hits,hosts,first_utc,last_utc,statuses,reason,rds_failed,rds_success,httperr_bad') + @($sorted | ForEach-Object { '{0},{1},{2},{3},{4},{5},{6},{7},{8},{9}' -f $_.Ip, $_.Hits, $_.Hosts, $_.First, $_.Last, $_.Statuses, $_.Reason, $_.RdsFail, $_.RdsOk, $_.HttpBad })
[System.IO.File]::WriteAllLines($csv, [string[]]$detail, $utf8)
$csvRange = Join-Path $OutDir 'range-suggestions.csv'
$dRange = @('cidr,candidate_ips,addresses_in_range,rds_failed,exploit_hits,successful_login_ips_inside,examples,never_block_overlap') + @($ranges | ForEach-Object { '{0},{1},{2},{3},{4},{5},{6},{7}' -f $_.Cidr, $_.Ips, $_.Size, $_.RdsFail, $_.Hits, $_.Success, $_.Examples, $_.Never })
[System.IO.File]::WriteAllLines($csvRange, [string[]]$dRange, $utf8)
$csvHttp = Join-Path $OutDir 'httperr-review.csv'
$httpSorted = @($httpReview | Sort-Object @{ Expression = { $_.Bad }; Descending = $true })
if ($he.Count -gt 0) {
    [System.IO.File]::WriteAllLines($csvHttp, [string[]](@('ip,httperr_bad,hosts,first_utc,last_utc') + @($httpSorted | ForEach-Object { '{0},{1},{2},{3},{4}' -f $_.Ip, $_.Bad, $_.Hosts, $_.First, $_.Last })), $utf8)
}
$csvEv = Join-Path $OutDir 'server-events.csv'
$evSorted = @($evRows | Sort-Object time_utc)
$dEv = @('time_utc,kind,event_id,provider,detail,host') + @($evSorted | ForEach-Object { '{0},{1},{2},{3},"{4}",{5}' -f $_.time_utc, $_.kind, $_.event_id, $_.provider, ([string]$_.detail -replace '"', "'"), $_.host })
[System.IO.File]::WriteAllLines($csvEv, [string[]]$dEv, $utf8)
$sorted200 = @($twoHundreds | Sort-Object @{ Expression = { if ($_.Assess -like 'page-sized*') { 1 } else { 0 } } }, SortKey)
$csv200 = Join-Path $OutDir 'payload-200s.csv'
$d200 = @('ip,hosts,ok200,sizes200,assessment,on_blocklist,first_utc,last_utc') + @($sorted200 | ForEach-Object { '{0},{1},{2},{3},"{4}",{5},{6},{7}' -f $_.Ip, $_.Hosts, $_.Ok, $_.Sizes, $_.Assess, $_.List, $_.First, $_.Last })
[System.IO.File]::WriteAllLines($csv200, [string[]]$d200, $utf8)

Write-Host ("Reports read: {0}" -f ($reporters -join ', '))
Write-Host ("IPs reported: {0}   private skipped: {1}   never-block: {2}   already blocked: {3}   below MinHits: {4}   excluded accounts: {6}   invalid: {5}" -f @(@($agg.Keys) + @($rds.Keys) | Select-Object -Unique).Count, $nPriv, $nNever, $nBlocked, $nLow, $nInvalid, $nUserEx)
if ($sorted.Count -eq 0) {
    Write-Host 'No new IPs.'
}
else {
    Write-Host ("New candidates: {0}" -f $sorted.Count)
    $sorted | Select-Object -First 50 | ForEach-Object { Write-Host ("   {0,-40} hits {1,-5} rds-failed {4,-5} httperr-bad {6,-5} hosts {2}  statuses {3} [{5}]" -f $_.Ip, $_.Hits, $_.Hosts, $_.Statuses, $_.RdsFail, $_.Reason, $_.HttpBad) }
    if ($sorted.Count -gt 50) { Write-Host ("   ... and {0} more in the files" -f ($sorted.Count - 50)) }
}
if ($ranges.Count -gt 0) {
    Write-Host ''
    Write-Host ("Range suggestions ({0}): {1} or more candidates inside one /16. Details: {2}" -f $ranges.Count, $MinRangeIps, $csvRange)
    $ranges | Select-Object -First 15 | ForEach-Object { Write-Host ("   {0,-20} {1,3} candidate IPs, {2,7} addresses, rds-failed {3,-6} successful logins inside: {4}{5}" -f $_.Cidr, $_.Ips, $_.Size, $_.RdsFail, $_.Success, $(if ($_.Success -gt 0 -or $_.Never -gt 0) { '   <- CHECK before blocking' } else { '' })) }
}
if ($he.Count -gt 0 -and -not $HttpErrCandidates) {
    Write-Host ''
    Write-Host ('HTTPERR: {0} IP(s) with {1}+ not-harmless lines, NOT added to the candidates (use -HttpErrCandidates to do that). Review: {2}' -f $httpSorted.Count, $MinHttpErrEvents, $csvHttp)
}
Write-Host ''
$evBad = @($evSorted | Where-Object { $_.kind -in 'unexpected-reboot', 'unexpected-shutdown', 'bugcheck', 'w3wp-crash' })
if ($evSorted.Count -eq 0 -and @(Get-ChildItem -LiteralPath $InDir -Filter 'events-*.csv' -File).Count -eq 0) {
    Write-Host 'Reboots and bugchecks: no events-*.csv files (run Export-HttpSysAndCrashes.ps1 on the servers).'
}
elseif ($evBad.Count -eq 0) {
    Write-Host ("Reboots and bugchecks: none unexpected ({0} event(s) in total). Details: {1}" -f $evSorted.Count, $csvEv)
}
else {
    Write-Host ("Reboots and bugchecks: {0} unexpected event(s). Details: {1}" -f $evBad.Count, $csvEv)
    $evBad | Select-Object -First 30 | ForEach-Object { Write-Host ("   {0}  {1,-20} {2}" -f $_.time_utc, $_.kind, $_.host) }
}
Write-Host ''
if ($sorted200.Count -eq 0) {
    Write-Host '200 responses to payloads: none.'
}
else {
    $nCheck = @($sorted200 | Where-Object { $_.Assess -notlike 'page-sized*' }).Count
    Write-Host ("200 responses to payloads: {0} IP(s), {1} need a look (small or unknown size). Details: {2}" -f $sorted200.Count, $nCheck, $csv200)
    $sorted200 | Select-Object -First 30 | ForEach-Object { Write-Host ("   {0,-40} 200s {1,-4} sizes {2,-18} {3} [{4}] {5}" -f $_.Ip, $_.Ok, $_.Sizes, $_.Assess, $_.List, $_.Hosts) }
}
Write-Host ''
Write-Host ("Written: {0} and {1}" -f $txt, $csv)
Write-Host 'Review before adding. Nothing was changed in the block list.'
