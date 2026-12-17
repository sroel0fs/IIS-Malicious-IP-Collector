<#
.SYNOPSIS
    Collects RDS brute-force data from the IIS logs (RD Web Access and RD Gateway) into one CSV per server.

.DESCRIPTION
    DATA-GATHERING version: run it by hand on each RD Web Access / RD Gateway server and send back the CSV.
    Read-only except for ONE output file: rds-<COMPUTERNAME>.csv in -OutDir. Needs no credentials, no internet,
    and no elevated rights beyond read access to the IIS logs.

    What is matched in the IIS logs
      RD Web Access  requests to /RDWeb/ ; the login form is a POST to /RDWeb/Pages/<lang>/login.aspx.
                     A failed login answers 200 (the form again), a successful one answers 302 (redirect).
      RD Gateway     requests to /rpc/rpcproxy.dll and /remoteDesktopGateway/ . A failed logon answers 401,
                     a working tunnel answers 200 with a user name in cs-username.
    Limits: IIS does not log the user name typed into the RD Web form, so the accounts under attack cannot be
    seen here (use the Security log 4625 / the RD Gateway operational log for that). Private, loopback and
    link-local sources are kept and marked private=true.

    Columns: ip,private,requests,first_utc,last_utc,web_posts,web_200,web_302,gw_requests,gw_401,gw_200,
             statuses,users,possible_success,host
      web_posts   POSTs to the RD Web login page (the guessing attempts)
      web_200/302 responses to those POSTs: 200 = rejected, 302 = accepted (!)
      gw_*        RD Gateway requests, 401 = rejected, 200 = accepted
      users       distinct cs-username values seen with a 2xx/3xx answer (up to 5, ';' separated)
      possible_success  yes when the IP got a 302 on the login POST or a 200 on the gateway with a user name.
                        Check these first, together with the Security log 4624 for the same second.

.PARAMETER OutDir
    Folder that receives rds-<host>.csv. Default: an "out" folder next to the script.

.PARAMETER LogDir
    IIS log root. Default: <system drive>\inetpub\logs\LogFiles

.PARAMETER HoursBack
    How far back to look, 1-8760. Default 168 (7 days), to get a useful amount of data.

.PARAMETER MinRequests
    Only export IPs with at least this many matching requests. Default 1.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Export-RdsIisBruteforce.ps1 -OutDir C:\Temp
#>
[CmdletBinding()]
param(
    [string]$OutDir = $(if ($PSScriptRoot) { Join-Path $PSScriptRoot 'out' } else { Join-Path (Get-Location).Path 'out' }),
    [string]$LogDir = "$env:SystemDrive\inetpub\logs\LogFiles",
    [ValidateRange(1, 8760)][int]$HoursBack = 168,
    [ValidateRange(1, 1000000)][int]$MinRequests = 1
)

$ErrorActionPreference = 'Stop'
$hostName = $env:COMPUTERNAME
$nowUtc = (Get-Date).ToUniversalTime()
$sinceStr = $nowUtc.AddHours(-$HoursBack).ToString('yyyy-MM-dd HH:mm:ss')   # IIS logs are UTC
$logFrom = (Get-Date).AddHours(-($HoursBack + 24))

# Cheap pre-filter, then the exact classification below
$pre = New-Object System.Text.RegularExpressions.Regex('/RDWeb/|/rpc/rpcproxy\.dll|/remoteDesktopGateway/', 'IgnoreCase, Compiled')
$reLogin = New-Object System.Text.RegularExpressions.Regex('^/RDWeb/Pages/[^ ?]*login\.aspx$', 'IgnoreCase, Compiled')
$reGw = New-Object System.Text.RegularExpressions.Regex('^/(rpc/rpcproxy\.dll|remoteDesktopGateway/)', 'IgnoreCase, Compiled')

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
        $tc = 0; $iSt = -1; $iUser = -1; $iMeth = -1; $iUri = -1
        while ($null -ne ($line = $sr.ReadLine())) {
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') {
                if ($line.StartsWith('#Fields:')) {
                    # cs-method and cs-uri-stem come before any unescaped space in the URL, so they are read from
                    # the FRONT. Everything from cs-username onward is read from the END of the line.
                    $names = $line.Substring(9).Trim().Split(' ')
                    $iMeth = [array]::IndexOf($names, 'cs-method')
                    $iUri = [array]::IndexOf($names, 'cs-uri-stem')
                    $ci = [array]::IndexOf($names, 'c-ip')
                    $ui = [array]::IndexOf($names, 'cs-username')
                    if ($ci -lt 0 -or $ui -lt 0 -or $ui -gt $ci) { $tc = 0; continue }
                    $tail = $names[$ui..($names.Count - 1)]
                    $tc = $tail.Count
                    $iUser = 0
                    $iIp = [array]::IndexOf($tail, 'c-ip')
                    $iSt = [array]::IndexOf($tail, 'sc-status')
                }
                continue
            }
            if ($tc -eq 0 -or $iMeth -lt 0 -or $iUri -lt 0 -or $iSt -lt 0) { continue }
            if (-not $pre.IsMatch($line)) { continue }
            $p = $line.Split(' ')
            if ($p.Count -lt ($tc + 4)) { continue }
            $ts = $p[0] + ' ' + $p[1]
            if ([string]::CompareOrdinal($ts, $sinceStr) -lt 0) { continue }
            $stem = $p[$iUri]
            $isLogin = ($p[$iMeth] -eq 'POST') -and $reLogin.IsMatch($stem)
            $isGw = $reGw.IsMatch($stem)
            if (-not $isLogin -and -not $isGw) { continue }
            $b = $p.Count - $tc
            $ipo = ConvertTo-StrictIp $p[$b + $iIp]
            if ($null -eq $ipo) { continue }
            if ($ipo.IsIPv4MappedToIPv6) { $ipo = $ipo.MapToIPv4() }
            $key = $ipo.ToString()
            $st = $p[$b + $iSt]
            $user = $p[$b + $iUser]
            if (-not $agg.ContainsKey($key)) { $agg[$key] = [pscustomobject]@{ N = 0; First = $ts; Last = $ts; St = @{}; Posts = 0; W200 = 0; W302 = 0; Gw = 0; G401 = 0; G200 = 0; Users = @{} } }
            $e = $agg[$key]
            $e.N++; $total++
            if ([string]::CompareOrdinal($ts, $e.First) -lt 0) { $e.First = $ts }
            if ([string]::CompareOrdinal($ts, $e.Last) -gt 0) { $e.Last = $ts }
            if ($st) { $e.St[$st] = $true }
            $okUser = ($user -and $user -ne '-' -and ($st -match '^[23]\d\d$'))
            if ($isLogin) {
                $e.Posts++
                if ($st -eq '200') { $e.W200++ } elseif ($st -eq '302') { $e.W302++ }
            }
            else {
                $e.Gw++
                if ($st -eq '401') { $e.G401++ } elseif ($st -eq '200') { $e.G200++ }
            }
            if ($okUser) { $e.Users[($user -replace '[,"\r\n;|]', '_')] = $true }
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

$rows = @($agg.GetEnumerator() | Where-Object { $_.Value.N -ge $MinRequests } | Sort-Object { $_.Value.N } -Descending | ForEach-Object {
        $v = $_.Value
        $priv = Test-Private ([System.Net.IPAddress]::Parse($_.Key))
        $succ = if ($v.W302 -gt 0 -or ($v.G200 -gt 0 -and $v.Users.Count -gt 0)) { 'yes' } else { 'no' }
        '{0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10},{11},{12},{13},{14}' -f $_.Key, $priv.ToString().ToLower(), $v.N,
        (($v.First -replace ' ', 'T') + 'Z'), (($v.Last -replace ' ', 'T') + 'Z'), $v.Posts, $v.W200, $v.W302, $v.Gw, $v.G401, $v.G200,
        (($v.St.Keys | Sort-Object) -join '|'), (($v.Users.Keys | Sort-Object | Select-Object -First 5) -join ';'), $succ, $hostName
    })
$lines = [string[]](@('ip,private,requests,first_utc,last_utc,web_posts,web_200,web_302,gw_requests,gw_401,gw_200,statuses,users,possible_success,host') + $rows)

if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$final = Join-Path $OutDir ("rds-{0}.csv" -f $hostName)
$tmp = $final + '.tmp'
[System.IO.File]::WriteAllLines($tmp, $lines, (New-Object System.Text.UTF8Encoding($false)))
Move-Item -LiteralPath $tmp -Destination $final -Force

$nSucc = @($rows | Where-Object { $_ -match ',yes,[^,]*$' }).Count
Write-Host ("{0}: {1} RD Web / RD Gateway request(s) from {2} IP(s) in the last {3} hours, {4} IP(s) with a possible success, {5} log file(s) read, {6} unreadable -> {7}" -f $hostName, $total, $rows.Count, $HoursBack, $nSucc, $files.Count, $readErrors, $final)
if ($files.Count -eq 0) { Write-Warning "No .log files in $LogDir were written in the window." }
