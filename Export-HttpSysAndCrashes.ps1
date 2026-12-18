<#
.SYNOPSIS
    Collects HTTP.sys error logs (HTTPERR) and unexpected reboots / bugchecks into two CSVs per server.

.DESCRIPTION
    DATA-GATHERING version: run it on each IIS / RD Web server (elevated: the HTTPERR folder and the System
    event log need administrator rights). Read-only except for TWO output files in -OutDir:
        httperr-<COMPUTERNAME>.csv   one row per source IP found in the HTTPERR logs
        events-<COMPUTERNAME>.csv    unexpected reboots, bugchecks and web worker crashes
    Needs no credentials and no internet.

    Why this exists: HTTP.sys sits in front of IIS. Requests it rejects (malformed requests, oversized
    headers, bad verbs, slow-connection attacks) never reach IIS, so they are missing from the IIS logs that the
    other export scripts read. They are written to C:\Windows\System32\LogFiles\HTTPERR instead.

    HTTPERR columns: ip,private,events,bad,first_utc,last_utc,reasons,statuses,host
      events   all HTTPERR lines from this IP
      bad      lines whose reason is NOT a harmless one. Harmless = idle keep-alive timeouts, dropped or reset
               connections, app pool or site stopped (Timer_ConnectionIdle, Connection_Dropped, Client_Reset,
               Connection_Abandoned_By_ReqQueue, AppOffline, Disabled, Timer_AppPool). A high 'bad' count is
               the signal: BadRequest, Verb, URL, Header, FieldLength, RequestLength, Timer_HeaderWait,
               Timer_MinBytesPerSecond and so on.
      reasons  the five most frequent reasons as Reason:count, '|' separated
      HTTPERR timestamps are LOCAL time of the server; they are converted to UTC here.

    Events columns: time_utc,kind,event_id,provider,detail,host
      unexpected-reboot    System 41, Kernel-Power: the system restarted without a clean shutdown
      unexpected-shutdown  System 6008, EventLog: the previous shutdown was unexpected
      bugcheck             System 1001, WER-SystemErrorReporting: the machine rebooted after a bugcheck (blue screen)
      planned-restart      System 1074, User32: a restart or shutdown someone or something asked for, for context
      w3wp-crash           Application 1000/1002: w3wp.exe (IIS worker process) crashed or hung
    A reboot or bugcheck that lines up with a burst of 'bad' HTTPERR lines from one IP is worth a closer look.

.PARAMETER OutDir
    Folder that receives the two files. Default: an "out" folder next to the script.

.PARAMETER LogDir
    HTTPERR folder. Default: <windir>\System32\LogFiles\HTTPERR

.PARAMETER Since
    Start of the window, local time of the server (for example 2026-12-09). Overrides -HoursBack.

.PARAMETER HoursBack
    How far back to look, 1-8760, when -Since is not given. Default 168 (7 days).

.PARAMETER NoEvents
    Skip the event log part (HTTPERR only).

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Export-HttpSysAndCrashes.ps1 -OutDir C:\Temp -Since 2026-12-09
#>
[CmdletBinding()]
param(
    [string]$OutDir = $(if ($PSScriptRoot) { Join-Path $PSScriptRoot 'out' } else { Join-Path (Get-Location).Path 'out' }),
    [string]$LogDir = "$env:SystemRoot\System32\LogFiles\HTTPERR",
    [datetime]$Since,
    [ValidateRange(1, 8760)][int]$HoursBack = 168,
    [switch]$NoEvents
)

$ErrorActionPreference = 'Stop'
$hostName = $env:COMPUTERNAME
$sinceLocal = if ($PSBoundParameters.ContainsKey('Since')) { $Since } else { (Get-Date).AddHours(-$HoursBack) }
$sinceStr = $sinceLocal.ToString('yyyy-MM-dd HH:mm:ss')
$logFrom = $sinceLocal.AddDays(-1)
$benign = New-Object System.Text.RegularExpressions.Regex('^(Timer_ConnectionIdle|Connection_Dropped|Client_Reset|Connection_Abandoned_By_ReqQueue|AppOffline|Disabled|Timer_AppPool)$', 'IgnoreCase')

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
function ConvertTo-UtcIso([string]$localText) {
    $d = [datetime]::MinValue
    if ([datetime]::TryParse($localText, [ref]$d)) { return $d.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }
    return $localText
}

# ---------------------------------------------------------------- HTTPERR
if (-not (Test-Path -LiteralPath $LogDir)) { throw "HTTPERR folder not found: $LogDir (use -LogDir, and run elevated)" }
$agg = @{}
$total = 0
$readErrors = 0
$files = @(Get-ChildItem -LiteralPath $LogDir -Filter *.log -File | Where-Object { $_.LastWriteTime -ge $logFrom })

foreach ($f in $files) {
    $fs = $null; $sr = $null
    try {
        $fs = [System.IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite')
        $sr = New-Object System.IO.StreamReader($fs)
        $iIp = -1; $tc = 0; $iSt = -1; $iReason = -1
        while ($null -ne ($line = $sr.ReadLine())) {
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') {
                if ($line.StartsWith('#Fields:')) {
                    # date time c-ip come first. The URI can hold stray spaces in malformed requests, so
                    # everything from sc-status onward is read from the END of the line.
                    $names = $line.Substring(9).Trim().Split(' ')
                    $iIp = [array]::IndexOf($names, 'c-ip')
                    $si = [array]::IndexOf($names, 'sc-status')
                    $tail = if ($si -ge 0) { $names[$si..($names.Count - 1)] } else { @() }
                    $tc = $tail.Count
                    $iSt = 0
                    $iReason = [array]::IndexOf($tail, 's-reason')
                }
                continue
            }
            if ($iIp -lt 0 -or $tc -eq 0 -or $iReason -lt 0) { continue }
            $p = $line.Split(' ')
            if ($p.Count -lt ($tc + 3)) { continue }
            $ts = $p[0] + ' ' + $p[1]
            if ([string]::CompareOrdinal($ts, $sinceStr) -lt 0) { continue }
            $ipo = ConvertTo-StrictIp $p[$iIp]
            if ($null -eq $ipo) { continue }
            if ($ipo.IsIPv4MappedToIPv6) { $ipo = $ipo.MapToIPv4() }
            $key = $ipo.ToString()
            $b = $p.Count - $tc
            $reason = $p[$b + $iReason]
            if (-not $reason -or $reason -eq '-') { $reason = 'unknown' }
            $reason = $reason -replace '[,"\r\n;|:]', '_'
            $st = $p[$b + $iSt]
            if (-not $agg.ContainsKey($key)) { $agg[$key] = [pscustomobject]@{ N = 0; Bad = 0; First = $ts; Last = $ts; Reasons = @{}; St = @{} } }
            $e = $agg[$key]
            $e.N++; $total++
            if (-not $benign.IsMatch($reason)) { $e.Bad++ }
            if ([string]::CompareOrdinal($ts, $e.First) -lt 0) { $e.First = $ts }
            if ([string]::CompareOrdinal($ts, $e.Last) -gt 0) { $e.Last = $ts }
            $e.Reasons[$reason] = 1 + [int]$e.Reasons[$reason]
            if ($st -and $st -ne '-') { $e.St[$st] = $true }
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

$rows = @($agg.GetEnumerator() | Sort-Object { $_.Value.Bad }, { $_.Value.N } -Descending | ForEach-Object {
        $v = $_.Value
        $priv = Test-Private ([System.Net.IPAddress]::Parse($_.Key))
        $top = ($v.Reasons.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { '{0}:{1}' -f $_.Key, $_.Value }) -join '|'
        '{0},{1},{2},{3},{4},{5},{6},{7},{8}' -f $_.Key, $priv.ToString().ToLower(), $v.N, $v.Bad,
        (ConvertTo-UtcIso $v.First), (ConvertTo-UtcIso $v.Last), $top, (($v.St.Keys | Sort-Object) -join '|'), $hostName
    })
$lines = [string[]](@('ip,private,events,bad,first_utc,last_utc,reasons,statuses,host') + $rows)
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$utf8 = New-Object System.Text.UTF8Encoding($false)
$final = Join-Path $OutDir ("httperr-{0}.csv" -f $hostName)
[System.IO.File]::WriteAllLines($final + '.tmp', $lines, $utf8)
Move-Item -LiteralPath ($final + '.tmp') -Destination $final -Force
$nBad = ($agg.Values | Measure-Object Bad -Sum).Sum
Write-Host ("{0}: {1} HTTPERR line(s) from {2} IP(s) since {3} (server time), {4} of them not harmless, {5} log file(s) read, {6} unreadable -> {7}" -f $hostName, $total, $rows.Count, $sinceStr, [int]$nBad, $files.Count, $readErrors, $final)
if ($files.Count -eq 0) { Write-Warning "No HTTPERR log files in $LogDir were written in the window." }

# ---------------------------------------------------------------- reboots, bugchecks, worker crashes
if (-not $NoEvents) {
    $ev = New-Object System.Collections.Generic.List[object]
    function Add-Events([hashtable]$filter, [scriptblock]$classify) {
        $found = @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue)
        foreach ($x in $found) {
            $kind = & $classify $x
            if (-not $kind) { continue }
            $msg = ([string]$x.Message -replace '[\r\n]+', ' ' -replace '"', "'").Trim()
            if ($msg.Length -gt 250) { $msg = $msg.Substring(0, 250) }
            $ev.Add([pscustomobject]@{ Time = $x.TimeCreated.ToUniversalTime(); Kind = $kind; Id = $x.Id; Provider = $x.ProviderName; Detail = $msg })
        }
    }
    try {
        Add-Events @{ LogName = 'System'; Id = 41, 6008, 1001, 1074; StartTime = $sinceLocal } {
            param($x)
            switch ($x.Id) {
                41 { if ($x.ProviderName -eq 'Microsoft-Windows-Kernel-Power') { 'unexpected-reboot' } }
                6008 { if ($x.ProviderName -eq 'EventLog') { 'unexpected-shutdown' } }
                1001 { if ($x.ProviderName -eq 'Microsoft-Windows-WER-SystemErrorReporting') { 'bugcheck' } }
                1074 { if ($x.ProviderName -eq 'User32') { 'planned-restart' } }
            }
        }
        Add-Events @{ LogName = 'Application'; Id = 1000, 1002; StartTime = $sinceLocal } {
            param($x)
            if ($x.ProviderName -in 'Application Error', 'Application Hang' -and [string]$x.Message -match 'w3wp\.exe') { 'w3wp-crash' }
        }
    }
    catch { Write-Warning ("Could not read the event logs (run elevated): {0}" -f $_.Exception.Message) }
    $sortedEv = @($ev | Sort-Object Time)
    $evLines = [string[]](@('time_utc,kind,event_id,provider,detail,host') + @($sortedEv | ForEach-Object {
                '{0},{1},{2},{3},"{4}",{5}' -f $_.Time.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"), $_.Kind, $_.Id, $_.Provider, $_.Detail, $hostName }))
    $evFinal = Join-Path $OutDir ("events-{0}.csv" -f $hostName)
    [System.IO.File]::WriteAllLines($evFinal + '.tmp', $evLines, $utf8)
    Move-Item -LiteralPath ($evFinal + '.tmp') -Destination $evFinal -Force
    $nBad2 = @($sortedEv | Where-Object { $_.Kind -in 'unexpected-reboot', 'unexpected-shutdown', 'bugcheck', 'w3wp-crash' }).Count
    Write-Host ("{0}: {1} event(s) since {2}, {3} of them unexpected reboots, bugchecks or w3wp crashes -> {4}" -f $hostName, $sortedEv.Count, $sinceStr, $nBad2, $evFinal)
}
