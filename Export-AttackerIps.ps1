<#
.SYNOPSIS
    Exports the source IPs of ASP.NET WebAdmin / NemesIIS style exploit requests from IIS logs to one CSV file.

.DESCRIPTION
    Run this on every IIS server, from a scheduled task (see README-ip-collection.md).
    Read-only on the server except for ONE output file: ips-<COMPUTERNAME>.csv in -OutDir.
    Needs no credentials and no internet access. Private, loopback and link-local sources are never exported.
    The file is replaced on every run, so it always reflects the last -HoursBack hours.

    Columns: ip,hits,first_utc,last_utc,statuses,ok200,sizes200,host
      ok200    = number of requests that got HTTP 200
      sizes200 = distinct sc-bytes of those 200 responses (up to 5, pipe separated). A rejected request that is
                 answered with a normal or custom error page has the size of that page; a working payload
                 usually returns a much smaller body.

.PARAMETER OutDir
    Folder that receives ips-<host>.csv. Use a shared folder that all servers can write to.
    Default: an "out" folder next to the script.

.PARAMETER LogDir
    IIS log root. Default: <system drive>\inetpub\logs\LogFiles

.PARAMETER HoursBack
    How far back to look, 1-8760. Default 72, so a daily run overlaps with the previous two days.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Export-AttackerIps.ps1 -OutDir \\fileserver\ioc
#>
[CmdletBinding()]
param(
    [string]$OutDir = $(if ($PSScriptRoot) { Join-Path $PSScriptRoot 'out' } else { Join-Path (Get-Location).Path 'out' }),
    [string]$LogDir = "$env:SystemDrive\inetpub\logs\LogFiles",
    [ValidateRange(1, 8760)][int]$HoursBack = 72
)

$ErrorActionPreference = 'Stop'
$hostName = $env:COMPUTERNAME
$nowUtc = (Get-Date).ToUniversalTime()
$sinceStr = $nowUtc.AddHours(-$HoursBack).ToString('yyyy-MM-dd HH:mm:ss')   # IIS logs are UTC
$logFrom = (Get-Date).AddHours(-($HoursBack + 24))

# Same payload markers as IIS-Compromise-Check.ps1
$markers = New-Object System.Text.RegularExpressions.Regex('X-VulTriggered|NEMESIIS|X-Nemesis|WScript\.Shell|BigMul|HttpContext\.Current|ASP\.NETWebAdminFiles|aspnet_webadmin|Process\.Start|mshta', 'IgnoreCase, Compiled')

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

if (-not (Test-Path -LiteralPath $LogDir)) { throw "IIS log folder not found: $LogDir (use -LogDir)" }

$agg = @{}
$total = 0
$readErrors = 0
$files = @(Get-ChildItem -LiteralPath $LogDir -Filter *.log -Recurse -File | Where-Object { $_.LastWriteTime -ge $logFrom })

foreach ($f in $files) {
    $fs = $null; $sr = $null
    try {
        $fs = [System.IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite')
        $sr = New-Object System.IO.StreamReader($fs)
        $tc = 0; $iSt = -1; $iB = -1
        while ($null -ne ($line = $sr.ReadLine())) {
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') {
                if ($line.StartsWith('#Fields:')) {
                    # Fields from c-ip onward are read from the END of the line, because an unescaped
                    # space in the URL shifts everything before them.
                    $names = $line.Substring(9).Trim().Split(' ')
                    $ci = [array]::IndexOf($names, 'c-ip')
                    if ($ci -lt 0) { $tc = 0; continue }
                    $tail = $names[$ci..($names.Count - 1)]
                    $tc = $tail.Count
                    $iSt = [array]::IndexOf($tail, 'sc-status')
                    $iB = [array]::IndexOf($tail, 'sc-bytes')
                }
                continue
            }
            if ($tc -eq 0) { continue }
            if (-not $markers.IsMatch($line)) { continue }
            $p = $line.Split(' ')
            if ($p.Count -lt ($tc + 3)) { continue }
            $ts = $p[0] + ' ' + $p[1]
            if ([string]::CompareOrdinal($ts, $sinceStr) -lt 0) { continue }
            $b = $p.Count - $tc
            $ip = $p[$b]
            $ipo = ConvertTo-StrictIp $ip
            if ($null -eq $ipo) { continue }
            if ($ipo.IsIPv4MappedToIPv6) { $ipo = $ipo.MapToIPv4() }
            if (Test-Private $ipo) { continue }
            $key = $ipo.ToString()
            $st = if ($iSt -ge 0) { $p[$b + $iSt] } else { '' }
            if (-not $agg.ContainsKey($key)) { $agg[$key] = [pscustomobject]@{ Hits = 0; First = $ts; Last = $ts; St = @{}; Ok = 0; Sz = @{} } }
            $e = $agg[$key]
            $e.Hits++; $total++
            if ([string]::CompareOrdinal($ts, $e.First) -lt 0) { $e.First = $ts }
            if ([string]::CompareOrdinal($ts, $e.Last) -gt 0) { $e.Last = $ts }
            if ($st) { $e.St[$st] = $true }
            if ($st -eq '200') {
                $e.Ok++
                if ($iB -ge 0 -and $p[$b + $iB] -match '^\d+$') { $e.Sz[$p[$b + $iB]] = $true }
            }
        }
    }
    catch {
        $readErrors++
        Write-Warning ("could not read {0}: {1}" -f $f.FullName, $_.Exception.Message)
    }
    finally {
        if ($sr) { $sr.Close() }
        if ($fs) { $fs.Close() }
    }
}

$rows = @($agg.GetEnumerator() | Sort-Object { $_.Value.Hits } -Descending | ForEach-Object {
        '{0},{1},{2},{3},{4},{5},{6},{7}' -f $_.Key, $_.Value.Hits, (($_.Value.First -replace ' ', 'T') + 'Z'), (($_.Value.Last -replace ' ', 'T') + 'Z'), (($_.Value.St.Keys | Sort-Object) -join '|'), $_.Value.Ok, (($_.Value.Sz.Keys | Sort-Object { [int]$_ } | Select-Object -First 5) -join '|'), $hostName
    })
$lines = [string[]](@('ip,hits,first_utc,last_utc,statuses,ok200,sizes200,host') + $rows)

if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$final = Join-Path $OutDir ("ips-{0}.csv" -f $hostName)
$tmp = $final + '.tmp'
[System.IO.File]::WriteAllLines($tmp, $lines, (New-Object System.Text.UTF8Encoding($false)))
Move-Item -LiteralPath $tmp -Destination $final -Force

Write-Host ("{0}: {1} payload request(s) from {2} public IP(s) in the last {3} hours, {4} log file(s) read, {5} unreadable -> {6}" -f $hostName, $total, $agg.Count, $HoursBack, $files.Count, $readErrors, $final)
