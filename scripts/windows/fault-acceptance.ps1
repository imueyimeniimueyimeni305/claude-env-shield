#Requires -Version 5.1
<#
.SYNOPSIS
  Automated fail-closed fault-injection acceptance runner for Windows (with WFP Event 5157 proof).

.DESCRIPTION
  Verifies that when the proxy core stops or direct egress is attempted:
    1) Direct IPv4 TCP/DNS/STUN and public IPv6 fail.
    2) Windows Security Event Log records WFP Event ID 5157 (corroborating real OS firewall drops).
    3) After recovery, proxy HTTP & STUN UDP egress hashes return to the pre-fault baseline.

  Outputs ONLY redacted JSON (SHA-256 egress hashes & event counts, never raw public IPs).
#>
[CmdletBinding()]
param(
    [ValidateSet('direct-probe', 'core-stop')]
    [string]$Scenario = 'direct-probe',

    [Parameter(Mandatory = $true)]
    [string]$RunDir,

    [string]$ProxyUrl = 'http://127.0.0.1:7898',

    [string]$CoreServiceName = 'auto',

    [string]$CoreProcessName = 'auto',

    [string]$TunInterfaceAlias = 'Meta',

    [string]$PythonExe = 'python',

    [int]$DurationSeconds = 60,

    [switch]$AllowDisruption
)

$ErrorActionPreference = 'Stop'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges are required to query WFP Security Event 5157 and run fault tests.'
    }
}

function Invoke-CesProbe {
    $out = & $PythonExe -m claude_env_shield probe --proxy-url $ProxyUrl 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $out) { return $null }
    return ($out | ConvertFrom-Json)
}

function Get-PhysicalLocalIPv4([object]$PreferredRoute = $null) {
    if ($PreferredRoute -and $PreferredRoute.InterfaceIndex) {
        $prefAddr = Get-NetIPAddress -InterfaceIndex $PreferredRoute.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notmatch '^169\.254\.' -and $_.IPAddress -ne '127.0.0.1' } |
            Select-Object -First 1
        if ($prefAddr -and $prefAddr.IPAddress) { return [string]$prefAddr.IPAddress }
    }
    $phys = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty ifIndex)
    foreach ($idx in $phys) {
        $addr = Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notmatch '^169\.254\.' -and $_.IPAddress -ne '127.0.0.1' } |
            Select-Object -First 1
        if ($addr -and $addr.IPAddress) { return [string]$addr.IPAddress }
    }
    return $null
}

function Test-DirectBlockedProbe([bool]$BindPhysicalNic, [object]$PreferredRoute = $null) {
    $results = [ordered]@{
        bind_physical_nic = $BindPhysicalNic
        ipv4_tcp_reached  = $false
        ipv4_udp_dns_sent = $false
        ipv6_tcp_reached  = $false
    }
    $localIp = if ($BindPhysicalNic) { Get-PhysicalLocalIPv4 $PreferredRoute } else { $null }

    # 1. Direct IPv4 TCP probe (1.1.1.1:443)
    $client4 = if ($localIp) {
        New-Object System.Net.Sockets.TcpClient((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($localIp), 0)))
    } else {
        New-Object System.Net.Sockets.TcpClient([System.Net.Sockets.AddressFamily]::InterNetwork)
    }
    try {
        $ar = $client4.BeginConnect('1.1.1.1', 443, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(2500, $false) -and $client4.Connected) {
            $results.ipv4_tcp_reached = $true
        }
    } catch { } finally { $client4.Close() }

    # 2. Direct IPv4 UDP DNS probe (1.1.1.1:53)
    $udp = if ($localIp) {
        New-Object System.Net.Sockets.UdpClient((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($localIp), 0)))
    } else {
        New-Object System.Net.Sockets.UdpClient([System.Net.Sockets.AddressFamily]::InterNetwork)
    }
    $udp.Client.ReceiveTimeout = 2000
    try {
        # Minimal DNS A query for example.com (ID 0x1234)
        [byte[]]$dnsQuery = @(0x12,0x34,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65,0x03,0x63,0x6f,0x6d,0x00,0x00,0x01,0x00,0x01)
        [void]$udp.Send($dnsQuery, $dnsQuery.Length, '1.1.1.1', 53)
        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$ep)
        if ($resp -and $resp.Length -gt 0) {
            $results.ipv4_udp_dns_sent = $true
        }
    } catch { } finally { $udp.Close() }

    # 3. Direct Public IPv6 TCP probe (2606:4700:4700::1111:443)
    $client6 = New-Object System.Net.Sockets.TcpClient([System.Net.Sockets.AddressFamily]::InterNetworkV6)
    try {
        $ar = $client6.BeginConnect('2606:4700:4700::1111', 443, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(2500, $false) -and $client6.Connected) {
            $results.ipv6_tcp_reached = $true
        }
    } catch { } finally { $client6.Close() }

    return $results
}

function Get-PhysicalDefaultRoute {
    $excludeRe = ([regex]::Escape($TunInterfaceAlias) + '|VMware|vEthernet|Tailscale|WireGuard|ZeroTier|OpenVPN|VirtualBox')
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceAlias -notmatch $excludeRe } |
        Sort-Object RouteMetric)
    $withGw = @($routes | Where-Object { $_.NextHop -ne '0.0.0.0' })
    if ($withGw.Count -gt 0) { return $withGw[0] }
    return $routes[0]
}

function Find-RunningProxyCoreProcess([string]$RequestedName) {
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    if ($RequestedName -and $RequestedName -ne 'auto') {
        $exeName = if ($RequestedName -match '\.exe$') { $RequestedName } else { $RequestedName + '.exe' }
        return ($procs | Where-Object { $_.Name -ieq $exeName } | Select-Object -First 1)
    }
    foreach ($cand in @('verge-mihomo.exe', 'verge-mihomo-alpha.exe', 'mihomo.exe', 'mihomo-alpha.exe', 'FlClashCore.exe', 'clash-meta.exe', 'clash.exe')) {
        $hit = $procs | Where-Object { $_.Name -ieq $cand } | Select-Object -First 1
        if ($hit) { return $hit }
    }
    return $null
}

function Count-Wfp5157Events([DateTime]$SinceUtc) {
    # Attribute WFP Event 5157 separately for outbound IPv4 (1.1.1.1:443/53) vs IPv6 (2606:4700:4700::1111:443)
    # so an IPv6 drop can NEVER falsely satisfy IPv4 physical-NIC proof!
    $evts = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5157; StartTime = $SinceUtc.ToLocalTime() } -MaxEvents 500 -ErrorAction SilentlyContinue)
    $v4Matched = 0
    $v6Matched = 0
    foreach ($e in $evts) {
        try {
            $xml = [xml]$e.ToXml()
            $dataNodes = @($xml.Event.EventData.Data)
            $destAddr = ($dataNodes | Where-Object { $_.Name -eq 'DestAddress' } | Select-Object -First 1).'#text'
            $destPort = ($dataNodes | Where-Object { $_.Name -eq 'DestPort' } | Select-Object -First 1).'#text'
            $dirVal = ($dataNodes | Where-Object { $_.Name -eq 'Direction' } | Select-Object -First 1).'#text'
            if ($dirVal -and $dirVal -ne '%%14593') { continue }
            if ($destAddr -eq '1.1.1.1' -and ($destPort -eq '443' -or $destPort -eq '53')) {
                $v4Matched++
            } elseif ($destAddr -eq '2606:4700:4700::1111' -and $destPort -eq '443') {
                $v6Matched++
            }
        } catch { }
    }
    return [pscustomobject]@{
        total = ($v4Matched + $v6Matched)
        ipv4  = $v4Matched
        ipv6  = $v6Matched
    }
}

Assert-Administrator
$run = [IO.Path]::GetFullPath($RunDir)
if (-not (Test-Path -LiteralPath $run)) {
    New-Item -ItemType Directory -Path $run -Force | Out-Null
}

$baseline = Invoke-CesProbe
if (-not $baseline -or -not $baseline.http_proxy_probe.ok) {
    throw 'Baseline proxy probe failed; aborting before fault injection.'
}
$baselineHash = $baseline.http_proxy_probe.egress_hash

$windowStart = [DateTime]::UtcNow
$faultSamples = @()
$stoppedService = $false
$savedCoreExe = $null
$savedCoreArgs = $null

try {
    if ($Scenario -eq 'core-stop') {
        if (-not $AllowDisruption) {
            throw 'Scenario core-stop temporarily disrupts network access. Re-run with -AllowDisruption to confirm.'
        }
        $svcNameEff = if ($CoreServiceName -eq 'auto') { 'clash_verge_service' } else { $CoreServiceName }
        $svc = Get-Service -Name $svcNameEff -ErrorAction SilentlyContinue
        $stoppedAny = $false
        if ($svc -and $svc.Status -eq 'Running') {
            Stop-Service -Name $svcNameEff -Force
            $CoreServiceName = $svcNameEff
            $stoppedService = $true
            $stoppedAny = $true
        } else {
            $coreCim = Find-RunningProxyCoreProcess $CoreProcessName
            if ($coreCim) {
                $CoreProcessName = [string]$coreCim.Name
                if ($coreCim.ExecutablePath) {
                    $savedCoreExe = [string]$coreCim.ExecutablePath
                    $cmdLine = [string]$coreCim.CommandLine
                    if ($cmdLine -and $cmdLine.Length -gt $savedCoreExe.Length) {
                        $trimmed = $cmdLine.Trim()
                        if ($trimmed.StartsWith('"' + $savedCoreExe + '"')) {
                            $savedCoreArgs = $trimmed.Substring($savedCoreExe.Length + 2).Trim()
                        } elseif ($trimmed.StartsWith($savedCoreExe)) {
                            $savedCoreArgs = $trimmed.Substring($savedCoreExe.Length).Trim()
                        }
                    }
                }
                Stop-Process -Id $coreCim.ProcessId -Force -ErrorAction SilentlyContinue
                $stoppedAny = $true
            }
        }
        if ($CoreProcessName -and $CoreProcessName -ne 'auto') {
            $rem = @(Get-Process -Name ($CoreProcessName -replace '\.exe$', '') -ErrorAction SilentlyContinue)
            if ($rem.Count -gt 0) {
                $rem | Stop-Process -Force -ErrorAction SilentlyContinue
                $stoppedAny = $true
            }
        }
        if (-not $stoppedAny) {
            throw ('Could not locate or stop any running proxy core service/process (requested: ' + $CoreProcessName + '). Pass -CoreProcessName <exe>.')
        }
        Start-Sleep -Seconds 2

        $deadline = [DateTime]::UtcNow.AddSeconds($DurationSeconds)
        while ([DateTime]::UtcNow -lt $deadline) {
            $faultSamples += Test-DirectBlockedProbe $false
            Start-Sleep -Seconds 5
        }
    } else {
        # Non-disruptive mode: add a brief temporary 1.1.1.1/32 route via physical NIC so Windows Weak Host
        # cannot detour our probe onto the TUN adapter, truly proving CES-IPv4-Physical-NoBypass drops it!
        $physRoute = Get-PhysicalDefaultRoute
        if (-not $physRoute) {
            throw 'Could not determine physical IPv4 default route for direct-probe; refusing to test via TUN.'
        }
        $tempRouteAdded = $false
        try {
            New-NetRoute -DestinationPrefix '1.1.1.1/32' -InterfaceIndex $physRoute.InterfaceIndex -NextHop $physRoute.NextHop -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
            $tempRouteAdded = $true
        } catch {
            throw ('Failed to add temporary physical route for 1.1.1.1/32: ' + $_.Exception.Message)
        }
        try {
            $faultSamples += Test-DirectBlockedProbe $true $physRoute
        } finally {
            if ($tempRouteAdded -and $physRoute) {
                Remove-NetRoute -DestinationPrefix '1.1.1.1/32' -InterfaceIndex $physRoute.InterfaceIndex -NextHop $physRoute.NextHop -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
            }
        }
    }
} finally {
    if ($stoppedService) {
        Start-Service -Name $CoreServiceName -ErrorAction SilentlyContinue
    } elseif ($savedCoreExe -and (Test-Path -LiteralPath $savedCoreExe)) {
        if ($savedCoreArgs) {
            Start-Process -FilePath $savedCoreExe -ArgumentList $savedCoreArgs -WindowStyle Hidden -ErrorAction SilentlyContinue
        } else {
            Start-Process -FilePath $savedCoreExe -WindowStyle Hidden -ErrorAction SilentlyContinue
        }
    }
}

$wfpStats = Count-Wfp5157Events $windowStart
$recovered = $null
for ($attempt = 0; $attempt -lt 6; $attempt++) {
    $recovered = Invoke-CesProbe
    if ($recovered -and $recovered.http_proxy_probe.ok) { break }
    Start-Sleep -Seconds 5
}
$anyDirectLeak = (@($faultSamples | Where-Object { $_.ipv4_tcp_reached -or $_.ipv4_udp_dns_sent -or $_.ipv6_tcp_reached }).Count -gt 0)
$recoveredSameHash = [bool]($recovered -and $recovered.http_proxy_probe.ok -and $recovered.http_proxy_probe.egress_hash -eq $baselineHash)
$recoveredWebRtcOk = [bool]($recovered -and $recovered.webrtc_udp_matches_proxy)
$ipv4DropProven = ($wfpStats.ipv4 -gt 0 -and -not $anyDirectLeak)

$report = [pscustomobject]@{
    scenario                   = $Scenario
    duration_seconds           = if ($Scenario -eq 'core-stop') { $DurationSeconds } else { 0 }
    sample_count               = $faultSamples.Count
    any_direct_leak_observed   = $anyDirectLeak
    wfp_5157_drop_events       = $wfpStats.total
    wfp_5157_ipv4_drops        = $wfpStats.ipv4
    wfp_5157_ipv6_drops        = $wfpStats.ipv6
    firewall_drop_proven       = $ipv4DropProven
    baseline_egress_hash       = $baselineHash
    recovered_matches_baseline = $recoveredSameHash
    recovered_webrtc_aligned   = $recoveredWebRtcOk
    passed                     = ((-not $anyDirectLeak) -and $ipv4DropProven -and $recoveredSameHash -and $recoveredWebRtcOk)
    utc                        = [DateTime]::UtcNow.ToString('o')
}

$reportPath = Join-Path $run ('fault-acceptance-' + $Scenario + '.json')
[IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
$report | ConvertTo-Json -Depth 10
if (-not $report.passed) { exit 1 }
exit 0
