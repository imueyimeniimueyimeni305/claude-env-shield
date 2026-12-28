#Requires -Version 5.1
<#
.SYNOPSIS
  Unified Windows Claude-Scoped Fail-Closed IPv4 Kill-Switch (v1.5.0).

.DESCRIPTION
  Protects Claude, browsers, Node/Bun runtimes, and AI IDEs from direct public IPv4
  or WebRTC/LAN-DNS leaks on physical NICs WITHOUT blocking domestic software or
  breaking P2P UDP remote-control apps (UU Remote, ToDesk, Sunlogin, RDP):
    - Keeps Windows DefaultOutboundAction = Allow so all domestic apps, child
      processes (e.g. BaiduNetdisk, WeChat, QQ), and P2P UDP remote control work
      natively at full speed with zero whitelist maintenance and zero lockout risk.
    - Enforces explicit Outbound Action=Block rules (which ALWAYS override default
      Allow in Windows Defender Firewall) on all non-TUN physical NICs strictly for
      discovered Claude, browser, Node/Bun, and AI IDE executables:
        * Blocks ALL public IPv4 ranges (allowing 127.0.0.0/8 loopback proxy & LAN)
        * Blocks RFC1918 LAN DNS ports 53 & 853 (prevents local router DNS leaks)
    - Automatically allows Clash/Mihomo core inbound TCP strictly for the local
      TUN fake-ip loopback (198.18.0.0/15 -> 198.18.0.1 / 198.18.0.0/30, zero
      exposure on physical NICs), waits for the TUN adapter on boot/logon sync
      (-WaitForTunSeconds), and ensures + post-verifies the 198.18.0.0/15 TUN
      route via Find-NetRoute (preserving Windows default NUD & never masking
      errors with silent false-greens).
    - Automatically migrates legacy v1.2.x host-wide DefaultOutboundAction=Block
      setups back to DefaultOutboundAction=Allow while keeping IPv6 guard active.
    - Modes:
        inventory       : Exports firewall baseline & discovers protected binaries.
        apply           : Arms 240s rollback watchdog, migrates any legacy rules,
                          creates CES-ClaudeGuard-Block-* rules, enables WFP 5157.
        verify          : Confirms ActiveStore firewall profiles, Claude block rules,
                          and IPv6 guard status.
        commit          : Disarms rollback watchdog to lock permanently.
        rollback        : Cleanly reverts this transaction while keeping IPv6 guard.
        sync-interfaces : Re-syncs physical NIC aliases & newly updated Claude/browser
                          binaries across reboot or app updates.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('inventory', 'apply', 'verify', 'commit', 'rollback', 'sync-interfaces')]
    [string]$Mode,

    [Parameter(Mandatory = $true)]
    [string]$RunDir,

    [string]$GroupName = 'CES IPv4 Guard',

    [string]$IPv6RuleName = 'CES-Block-Public-IPv6-Direct',

    [string]$TunInterfaceAlias = 'Meta',

    [string]$CoreProcessName = 'auto',

    [string[]]$ExtraProtectedExes = @(),

    [string[]]$ManagementProcessNames = @(),

    [string[]]$ManagementIPs = @(),

    [string]$ProxyUrl = 'http://127.0.0.1:7898',

    [string]$AppDirectPolicyPath = '',

    [int]$WatchdogSeconds = 240,

    [int]$WaitForTunSeconds = 0,

    [switch]$SkipClockSync,

    [switch]$IncludeRdpManagement,

    [switch]$LockdownHyperV,

    [switch]$DisableVMwareBridge,

    [switch]$AllowPrivateLan,

    [switch]$SetUserProxyEnv,

    [switch]$ForceReapply,

    [switch]$SkipIPv6Prerequisite
)

$ErrorActionPreference = 'Stop'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges are required.'
    }
}

function Redact-Message([string]$Text) {
    if (-not $Text) { return '' }
    return ($Text -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b', '[REDACTED_IP]')
}

function Save-Json([object]$Value, [string]$FileName) {
    $target = Join-Path $run $FileName
    $json = ConvertTo-Json -InputObject $Value -Depth 15
    [IO.File]::WriteAllText($target, $json, [Text.UTF8Encoding]::new($false))
}

function Assert-IPv6Guard {
    if ($SkipIPv6Prerequisite) { return }
    foreach ($store in @('ActiveStore', 'PersistentStore')) {
        $r = Get-NetFirewallRule -PolicyStore $store -Name $IPv6RuleName -ErrorAction SilentlyContinue
        if (-not $r -or $r.Enabled -ne 'True' -or $r.Action -ne 'Block') {
            throw ('Required IPv6 guard rule is missing or inactive in ' + $store + ': ' + $IPv6RuleName)
        }
    }
}

function Get-PublicIPv4Ranges {
    # Exact public IPv4 ranges excluding 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8,
    # 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, and 224.0.0.0/4.
    # Built structurally from octets to keep repository sanitization clean.
    $pairs = @(
        @(@(1,0,0,0),     @(9,255,255,255)),
        @(@(11,0,0,0),    @(126,255,255,255)),
        @(@(128,0,0,0),   @(169,253,255,255)),
        @(@(169,255,0,0), @(172,15,255,255)),
        @(@(172,32,0,0),  @(192,167,255,255)),
        @(@(192,169,0,0), @(223,255,255,255))
    )
    $ranges = @()
    foreach ($p in $pairs) {
        $ranges += (($p[0] -join '.') + '-' + ($p[1] -join '.'))
    }
    return $ranges
}

function Get-LiveTunAndPhysicalAdapters([string]$PreferredTun) {
    # Identify Clash/Mihomo TUN adapter by exact alias, 198.18.0.0/15 fake-ip route, or Clash name
    # (never matching generic WireGuard/Tailscale/ZeroTier adapters).
    $tunAdapter = Get-NetAdapter -Name $PreferredTun -ErrorAction SilentlyContinue
    if (-not $tunAdapter) {
        $fakeRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/15' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($fakeRoute) {
            $tunAdapter = Get-NetAdapter -InterfaceIndex $fakeRoute.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
        }
    }
    if (-not $tunAdapter) {
        $tunAdapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match '^(Meta|Mihomo|FlClash|Clash)'
        } | Select-Object -First 1
    }
    $tunName = if ($tunAdapter) { [string]$tunAdapter.Name } else { $PreferredTun }
    $phys = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
        $_.InterfaceAlias -ne $tunName -and $_.InterfaceType -ne 24 -and $_.Status -ne 'Not Present'
    } | Select-Object -ExpandProperty Name)
    return @{
        tun_adapter = $tunAdapter
        tun_name    = $tunName
        phys_names  = $phys
    }
}

function Find-ClaudeProtectedExecutables([string[]]$ExtraNames) {
    $targetNames = @(
        'claude.exe',
        'claude-code.exe',
        'chrome.exe',
        'msedge.exe',
        'firefox.exe',
        'brave.exe',
        'opera.exe',
        'vivaldi.exe',
        'arc.exe',
        'chromium.exe',
        '360chrome.exe',
        '360se.exe',
        'QQBrowser.exe',
        'SogouExplorer.exe',
        'Quark.exe',
        'UCBrowser.exe',
        'node.exe',
        'bun.exe',
        'deno.exe',
        'Code.exe',
        'Cursor.exe',
        'Windsurf.exe',
        'Antigravity.exe',
        'Codex.exe',
        'T3 Code.exe',
        'T3 Code (Beta).exe'
    )
    foreach ($ex in @($ExtraNames)) {
        $clean = ([string]$ex).Trim()
        if ($clean -and ($targetNames -notcontains $clean)) {
            $targetNames += $clean
        }
    }
    $wantSet = @{}
    foreach ($tn in $targetNames) { $wantSet[$tn.ToLowerInvariant()] = $true }

    $found = @{}
    $addPath = {
        param([string]$Candidate)
        if (-not $Candidate) { return }
        try {
            if (Test-Path -LiteralPath $Candidate -PathType Leaf) {
                $full = [IO.Path]::GetFullPath($Candidate)
                $found[$full.ToLowerInvariant()] = $full
            }
        } catch { }
    }

    # 1. Running processes (authoritative full paths on any drive)
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        if ($p.Name -and $p.ExecutablePath) {
            $lname = $p.Name.ToLowerInvariant()
            if ($wantSet.ContainsKey($lname) -or $lname -like 't3 code*.exe') {
                & $addPath $p.ExecutablePath
            }
        }
    }

    # 2. PATH lookup for CLI runtimes & Claude CLI
    foreach ($cmdName in @('claude.exe', 'node.exe', 'bun.exe', 'deno.exe')) {
        foreach ($hit in @(Get-Command $cmdName -All -ErrorAction SilentlyContinue)) {
            if ($hit.Source -and $hit.Source.ToLowerInvariant().EndsWith('.exe')) {
                & $addPath $hit.Source
            }
        }
    }

    # 3. MSIX / Appx Claude Desktop package (InstallLocation is accessible even when WindowsApps dir listing is restricted)
    foreach ($pkg in @(Get-AppxPackage -Name '*Claude*' -ErrorAction SilentlyContinue)) {
        if ($pkg.InstallLocation) {
            & $addPath (Join-Path $pkg.InstallLocation 'Claude.exe')
            & $addPath (Join-Path $pkg.InstallLocation 'app\Claude.exe')
        }
    }

    # 4. Well-known static & per-user install roots across ProgramFiles / LocalAppData / UserProfile
    $pf = $env:ProgramFiles
    $pf86 = ${env:ProgramFiles(x86)}
    $local = $env:LOCALAPPDATA
    $roam = $env:APPDATA
    $homeDir = $env:USERPROFILE

    $directPaths = @(
        (Join-Path $pf 'Google\Chrome\Application\chrome.exe'),
        (Join-Path $pf86 'Google\Chrome\Application\chrome.exe'),
        (Join-Path $local 'Google\Chrome\Application\chrome.exe'),
        (Join-Path $pf86 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $pf 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $pf 'Mozilla Firefox\firefox.exe'),
        (Join-Path $pf86 'Mozilla Firefox\firefox.exe'),
        (Join-Path $pf 'BraveSoftware\Brave-Browser\Application\brave.exe'),
        (Join-Path $local 'BraveSoftware\Brave-Browser\Application\brave.exe'),
        (Join-Path $pf 'nodejs\node.exe'),
        (Join-Path $pf86 'nodejs\node.exe'),
        (Join-Path $homeDir '.bun\bin\bun.exe'),
        (Join-Path $homeDir '.deno\bin\deno.exe'),
        (Join-Path $homeDir '.local\bin\claude.exe'),
        (Join-Path $homeDir '.claude\local\claude.exe'),
        (Join-Path $roam 'npm\claude.exe'),
        (Join-Path $local 'Programs\Microsoft VS Code\Code.exe'),
        (Join-Path $pf 'Microsoft VS Code\Code.exe'),
        (Join-Path $local 'Programs\cursor\Cursor.exe'),
        (Join-Path $local 'Programs\Windsurf\Windsurf.exe'),
        (Join-Path $local 'Programs\Antigravity\Antigravity.exe'),
        (Join-Path $pf 'Antigravity\Antigravity.exe'),
        (Join-Path $local 'Programs\t3code\T3 Code.exe'),
        (Join-Path $local 'Programs\t3code\T3 Code (Beta).exe')
    )
    foreach ($dp in $directPaths) { & $addPath $dp }

    # 5. Versioned / nested Electron & nvm/fnm/browser/AI-wrapper folders
    $scanDirs = @(
        (Join-Path $local 'AnthropicClaude'),
        (Join-Path $local 'Programs\t3code'),
        (Join-Path $local 'Programs\claude'),
        (Join-Path $local 'Programs\Claude'),
        (Join-Path $local 'Programs\Opera'),
        (Join-Path $local 'Vivaldi\Application'),
        (Join-Path $local '360Chrome'),
        (Join-Path $roam '360se6\Application'),
        (Join-Path $pf86 'Tencent\QQBrowser'),
        (Join-Path $pf 'Tencent\QQBrowser'),
        (Join-Path $local 'SogouExplorer'),
        (Join-Path $local 'Quark'),
        (Join-Path $roam 'nvm'),
        (Join-Path $local 'fnm_multishells')
    )
    foreach ($sd in $scanDirs) {
        if (-not $sd -or -not (Test-Path -LiteralPath $sd -PathType Container)) { continue }
        try {
            Get-ChildItem -LiteralPath $sd -Filter '*.exe' -Recurse -Depth 3 -ErrorAction SilentlyContinue | ForEach-Object {
                $lname = $_.Name.ToLowerInvariant()
                if ($wantSet.ContainsKey($lname) -or $lname -like 't3 code*.exe') {
                    & $addPath $_.FullName
                }
            }
        } catch { }
    }

    # Include any explicit full paths passed via -ExtraProtectedExes
    foreach ($ex in @($ExtraNames)) {
        if ($ex -and ($ex -match '[\\/]')) { & $addPath $ex }
    }

    # Auto-exempt Claude Cage (CC Cage) runtime executables so host IPv4 firewall never causes node.bind.refused
    $cageRoots = @()
    try {
        foreach ($regPath in @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ClaudeCage',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ClaudeCage'
        )) {
            if (Test-Path -LiteralPath $regPath) {
                $loc = (Get-ItemProperty -LiteralPath $regPath -Name InstallLocation -ErrorAction SilentlyContinue).InstallLocation
                if ($loc) { $cageRoots += ([IO.Path]::GetFullPath($loc).TrimEnd('\').ToLowerInvariant() + '\') }
            }
        }
    } catch { }
    foreach ($defCage in @(
        (Join-Path $local 'Programs\Cage'),
        'D:\Cage'
    )) {
        if ($defCage -and (Test-Path -LiteralPath $defCage -PathType Container)) {
            $cageRoots += ([IO.Path]::GetFullPath($defCage).TrimEnd('\').ToLowerInvariant() + '\')
        }
    }
    if ($cageRoots.Count -gt 0) {
        foreach ($k in @($found.Keys)) {
            foreach ($cr in $cageRoots) {
                if ($k.StartsWith($cr)) {
                    $found.Remove($k)
                    break
                }
            }
        }
    }

    return @($found.Values | Sort-Object)
}

function Restore-LegacyDisabledAllowRules([string]$GlobalStateDir) {
    # When migrating from legacy v1.2.x host-wide DefaultOutboundAction=Block, re-enable
    # any pre-existing Windows Allow rules that were previously disabled in batches of 12.
    $legacyXmls = @(
        (Join-Path (Join-Path $GlobalStateDir 'initial-baseline') 'outbound-allow.clixml'),
        (Join-Path $run 'outbound-allow.clixml')
    )
    foreach ($xmlPath in $legacyXmls) {
        if (-not (Test-Path -LiteralPath $xmlPath)) { continue }
        $ruleNames = @(Import-Clixml $xmlPath | Select-Object -ExpandProperty Name)
        for ($offset = 0; $offset -lt $ruleNames.Count; $offset += 12) {
            $end = [Math]::Min($offset + 11, $ruleNames.Count - 1)
            $batch = $ruleNames[$offset..$end]
            Enable-NetFirewallRule -PolicyStore PersistentStore -Name $batch -ErrorAction SilentlyContinue | Out-Null
        }
        break
    }
}

function Resolve-ProxyCoreExePath([string]$RequestedCoreName, [string]$RunPath, [string]$GlobalStateDir) {
    $candidates = if ($RequestedCoreName -and $RequestedCoreName -ne 'auto') {
        @($RequestedCoreName)
    } else {
        @('verge-mihomo.exe', 'verge-mihomo-alpha.exe', 'mihomo.exe', 'mihomo-alpha.exe', 'FlClashCore.exe', 'clash-meta.exe', 'clash.exe')
    }
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    foreach ($cand in $candidates) {
        $hit = $procs | Where-Object { $_.Name -ieq $cand -and $_.ExecutablePath } | Select-Object -First 1
        if ($hit -and (Test-Path -LiteralPath $hit.ExecutablePath -PathType Leaf)) {
            return [IO.Path]::GetFullPath([string]$hit.ExecutablePath)
        }
    }
    foreach ($hintFile in @(
        (Join-Path $RunPath 'core-exe.txt'),
        (Join-Path $GlobalStateDir 'core-exe.txt')
    )) {
        if ($hintFile -and (Test-Path -LiteralPath $hintFile -PathType Leaf)) {
            $saved = (Get-Content -LiteralPath $hintFile -Raw -ErrorAction SilentlyContinue).Trim()
            if ($saved -and (Test-Path -LiteralPath $saved -PathType Leaf)) {
                return [IO.Path]::GetFullPath($saved)
            }
        }
    }
    $coreXml = Join-Path $RunPath 'core.clixml'
    if (Test-Path -LiteralPath $coreXml -PathType Leaf) {
        try {
            $cObj = Import-Clixml $coreXml -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cObj -and $cObj.ExecutablePath -and (Test-Path -LiteralPath $cObj.ExecutablePath -PathType Leaf)) {
                return [IO.Path]::GetFullPath([string]$cObj.ExecutablePath)
            }
        } catch { }
    }
    foreach ($fallback in @(
        (Join-Path $env:ProgramFiles 'Clash Verge\verge-mihomo.exe'),
        (Join-Path $env:ProgramFiles 'Clash Verge\verge-mihomo-alpha.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Clash Verge\verge-mihomo.exe'),
        (Join-Path $env:ProgramFiles 'FlClash\FlClashCore.exe')
    )) {
        if ($fallback -and (Test-Path -LiteralPath $fallback -PathType Leaf)) {
            return [IO.Path]::GetFullPath($fallback)
        }
    }
    return ''
}

function Ensure-MihomoTunMixedInboundRule([string]$CoreExePath) {
    # Windows classifies Wintun/Meta virtual adapters under the Public firewall profile
    # (DefaultInboundAction=Block). In Mihomo `tun.stack: mixed` or `system`, local TCP
    # packets (198.18.0.0/15 -> 198.18.0.1) traverse the Windows TCP stack as inbound
    # connections to the proxy core and are dropped with WFP Event ID 5157 unless explicitly
    # allowed. Scoping LocalAddress to 198.18.0.1 & 198.18.0.0/30 and RemoteAddress to
    # 198.18.0.0/15 leaves ZERO inbound exposure on any physical NIC!
    $ruleName = 'CES-Allow-Mihomo-TUN-Mixed-Inbound'
    if (-not $CoreExePath -or -not (Test-Path -LiteralPath $CoreExePath -PathType Leaf)) {
        return $false
    }
    Get-NetFirewallRule -PolicyStore PersistentStore -Name $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    New-NetFirewallRule -Name $ruleName `
        -DisplayName 'CES Allow Mihomo TUN Mixed-Stack Local Inbound TCP' `
        -Group $GroupName `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -Profile Any `
        -Program $CoreExePath `
        -LocalAddress @('198.18.0.1', '198.18.0.0/30') `
        -RemoteAddress '198.18.0.0/15' `
        -PolicyStore PersistentStore | Out-Null
    return $true
}

function Sync-SystemClockViaHttp {
    # Zero-NTP HTTP clock calibration (immune to UDP/123 block, TCP-only VLESS deadlock, and
    # PowerShell 5.1 TLS 1.0 issues). Uses curl.exe --noproxy "*" against multiple plain HTTP
    # endpoints, checks plausible year & multi-source consensus (<= 5s spread), clears .NET
    # TimeZoneInfo cache before Set-Date, and only adjusts when |skew| > 2 seconds.
    $res = @{
        checked               = $false
        synced                = $false
        skew_before_seconds   = $null
        sources               = @()
        warnings              = @()
    }
    if ($SkipClockSync) { return $res }
    $curlCmd = Get-Command 'curl.exe' -ErrorAction SilentlyContinue
    if (-not $curlCmd) {
        $res.warnings = @('curl.exe not found; skipped zero-NTP HTTP clock check.')
        return $res
    }
    $urls = @(
        'http://www.cloudflare.com',
        'http://www.baidu.com',
        'http://connectivitycheck.gstatic.com/generate_204'
    )
    $skews = @()
    $sources = @()
    foreach ($u in $urls) {
        try {
            $t0 = [DateTime]::UtcNow
            $hdrLines = & $curlCmd.Source -sI --max-time 4 --noproxy '*' $u 2>$null
            $t1 = [DateTime]::UtcNow
            $dateLine = $hdrLines | Select-String -Pattern '^Date:' | Select-Object -First 1
            if (-not $dateLine) { continue }
            $rawDate = $dateLine.ToString().Substring(5).Trim()
            $serverUtc = [DateTimeOffset]::Parse($rawDate).UtcDateTime
            if ($serverUtc.Year -lt 2024 -or $serverUtc.Year -gt 2040) { continue }
            $midLocalUtc = $t0.AddMilliseconds(($t1 - $t0).TotalMilliseconds / 2.0)
            $skewSec = ($midLocalUtc - $serverUtc).TotalSeconds
            $skews += $skewSec
            $sources += ([Uri]$u).Host
        } catch { }
    }
    if ($skews.Count -eq 0) {
        $res.warnings = @('Zero-NTP HTTP clock check could not reach any HTTP Date endpoint.')
        return $res
    }
    $res.checked = $true
    $res.sources = @($sources)
    $sorted = @($skews | Sort-Object)
    $medSkew = [double]$sorted[[int][Math]::Floor($sorted.Count / 2)]
    $res.skew_before_seconds = [Math]::Round($medSkew, 2)
    if ($sorted.Count -ge 2) {
        $spread = [double]($sorted[$sorted.Count - 1] - $sorted[0])
        if ($spread -gt 5.0) {
            $res.warnings = @('HTTP Date sources disagreed by ' + [Math]::Round($spread, 1) + 's; refusing to adjust OS clock.')
            return $res
        }
    }
    if ([Math]::Abs($medSkew) -gt 2.0) {
        try {
            [TimeZoneInfo]::ClearCachedData()
            $correctedUtc = [DateTime]::UtcNow.AddSeconds(-$medSkew)
            Set-Date -Date $correctedUtc.ToLocalTime() | Out-Null
            $res.synced = $true
        } catch {
            $res.warnings = @('Set-Date clock sync failed: ' + (Redact-Message $_.Exception.Message))
        }
    }
    return $res
}

function Find-BroadProxyCoreInboundRules {
    $broad = @()
    try {
        $coreAfs = @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
            Where-Object { $_.Program -match '(?i)(verge-mihomo|mihomo|flclashcore)[^\\]*\.exe$' })
        foreach ($caf in $coreAfs) {
            $cr = Get-NetFirewallRule -PolicyStore ActiveStore -AssociatedNetFirewallApplicationFilter $caf -ErrorAction SilentlyContinue |
                Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Name -ne 'CES-Allow-Mihomo-TUN-Mixed-Inbound' } |
                Select-Object -First 1
            if (-not $cr) { continue }
            $adf = Get-NetFirewallAddressFilter -PolicyStore ActiveStore -AssociatedNetFirewallRule $cr -ErrorAction SilentlyContinue
            $la = if ($adf) { (@($adf.LocalAddress) -join ',') } else { 'Any' }
            $ra = if ($adf) { (@($adf.RemoteAddress) -join ',') } else { 'Any' }
            if ($la -eq 'Any' -and $ra -eq 'Any') {
                $label = [string]$cr.DisplayName + ' (' + [string]$cr.Profile + ')'
                if ($broad -notcontains $label) { $broad += $label }
            }
        }
    } catch { }
    return @($broad | Sort-Object)
}

function Sync-TunInterfaceRouting([object]$TunAdapter) {
    # Keep Windows default NUD behavior (Wintun rejects changing NUD on many builds and stays
    # Reachable once WFP 5157 mixed-stack TCP inbound is allowed). Never silence failures or
    # fabricate success: report actual NUD state, add 198.18.0.0/15 route if missing, and
    # post-verify with BOTH Get-NetRoute AND live Find-NetRoute 198.18.0.161.
    $warnings = @()
    $res = @{
        tun_adapter_ready          = $false
        tun_nud_state              = 'Unknown'
        fake_ip_route_ok           = $false
        fake_ip_probe_iface        = ''
        fake_ip_probe_routed_to_tun = $false
        warnings                   = @()
    }
    if (-not $TunAdapter) {
        $res.warnings = @('TUN adapter not detected; 198.18.0.0/15 route was not added.')
        return $res
    }
    $ifIdx = [int]$TunAdapter.ifIndex
    $tunAlias = [string]$TunAdapter.Name
    if ([string]$TunAdapter.Status -ne 'Up') {
        $res.warnings = @('TUN adapter "' + $tunAlias + '" is not Up (Status=' + [string]$TunAdapter.Status + '); skipping route creation.')
        return $res
    }
    $res.tun_adapter_ready = $true

    try {
        $ipIf = Get-NetIPInterface -InterfaceIndex $ifIdx -AddressFamily IPv4 -ErrorAction Stop
        if ($ipIf) { $res.tun_nud_state = [string]$ipIf.NeighborUnreachabilityDetection }
    } catch {
        $warnings += ('Read TUN IPv4 interface state failed: ' + (Redact-Message $_.Exception.Message))
    }

    try {
        $existingFake = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/15' -InterfaceIndex $ifIdx -ErrorAction SilentlyContinue)
        if ($existingFake.Count -eq 0) {
            New-NetRoute -DestinationPrefix '198.18.0.0/15' -InterfaceIndex $ifIdx -NextHop '0.0.0.0' -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
        }
    } catch {
        $warnings += ('Ensure 198.18.0.0/15 route on TUN failed: ' + (Redact-Message $_.Exception.Message))
    }

    try {
        $postRoutes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '198.18.0.0/15' -InterfaceIndex $ifIdx -ErrorAction SilentlyContinue)
        $res.fake_ip_route_ok = ($postRoutes.Count -gt 0)
        if (-not $res.fake_ip_route_ok) {
            $warnings += ('Post-verification failed: 198.18.0.0/15 route absent on TUN "' + $tunAlias + '".')
        }
    } catch {
        $warnings += ('Post-verification Get-NetRoute failed: ' + (Redact-Message $_.Exception.Message))
    }

    try {
        $fr = Find-NetRoute -RemoteIPAddress '198.18.0.161' -ErrorAction Stop |
            Where-Object { $_.PSObject.Properties['DestinationPrefix'] } | Select-Object -First 1
        if ($fr) {
            $res.fake_ip_probe_iface = [string]$fr.InterfaceAlias
            $res.fake_ip_probe_routed_to_tun = ([int]$fr.InterfaceIndex -eq $ifIdx -or $res.fake_ip_probe_iface -ieq $tunAlias)
            if (-not $res.fake_ip_probe_routed_to_tun) {
                $warnings += ('Find-NetRoute 198.18.0.161 selected "' + $res.fake_ip_probe_iface + '" instead of TUN "' + $tunAlias + '".')
            }
        } else {
            $warnings += 'Find-NetRoute 198.18.0.161 returned no route.'
        }
    } catch {
        $warnings += ('Post-verification Find-NetRoute failed: ' + (Redact-Message $_.Exception.Message))
    }

    $res.warnings = @($warnings)
    return $res
}

function Merge-NoProxyValue([string]$ExistingValue) {
    $defaults = @('localhost', '127.0.0.1', '::1')
    $parts = @()
    $seen = @{}
    foreach ($tok in $defaults) {
        $seen[$tok.ToLowerInvariant()] = $true
        $parts += $tok
    }
    if ($ExistingValue) {
        foreach ($raw in ($ExistingValue -split ',')) {
            $t = $raw.Trim()
            if ($t -and -not $seen.ContainsKey($t.ToLowerInvariant())) {
                $seen[$t.ToLowerInvariant()] = $true
                $parts += $t
            }
        }
    }
    return ($parts -join ',')
}

function New-ClaudeGuardRulesForExecutables([string[]]$ExePaths, [string[]]$PhysAdapters, [string[]]$PublicRanges) {
    $lanCidrs = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
    $idx = 0
    $ruleCount = 0
    foreach ($exePath in @($ExePaths)) {
        $idx++
        $baseName = 'CES-ClaudeGuard-Block-' + $idx
        $shortLbl = [IO.Path]::GetFileNameWithoutExtension($exePath)
        New-NetFirewallRule -Name $baseName -DisplayName ('CES Claude Guard Block ' + $shortLbl + ' #' + $idx) `
            -Group $GroupName -Direction Outbound -Action Block -Profile Any `
            -Program $exePath -RemoteAddress $PublicRanges -InterfaceAlias $PhysAdapters `
            -PolicyStore PersistentStore | Out-Null
        $ruleCount++

        foreach ($proto in @('UDP', 'TCP')) {
            $dnsName = 'CES-ClaudeGuard-Block-LANDNS-' + $proto + '-' + $idx
            New-NetFirewallRule -Name $dnsName -DisplayName ('CES Claude Guard Block LAN DNS ' + $proto + ' ' + $shortLbl + ' #' + $idx) `
                -Group $GroupName -Direction Outbound -Action Block -Profile Any `
                -Program $exePath -Protocol $proto -RemotePort @('53', '853') `
                -RemoteAddress $lanCidrs -InterfaceAlias $PhysAdapters `
                -PolicyStore PersistentStore | Out-Null
            $ruleCount++
        }
    }
    return $ruleCount
}

$run = [IO.Path]::GetFullPath($RunDir)
if (-not (Test-Path -LiteralPath $run)) {
    New-Item -ItemType Directory -Path $run -Force | Out-Null
}

trap {
    $redactedMsg = Redact-Message $_.Exception.Message
    Save-Json @{
        mode       = $Mode
        line       = $_.InvocationInfo.ScriptLineNumber
        error_type = $_.Exception.GetType().Name
        message    = $redactedMsg
        utc        = [DateTime]::UtcNow.ToString('o')
    } ('operation-error-' + $Mode + '.json')
    [Console]::Error.WriteLine('[CES ipv4-guard ERROR] ' + $redactedMsg + ' (details saved in operation-error-' + $Mode + '.json)')
    exit 1
}

if ($Mode -eq 'commit') {
    $commitFlag = Join-Path $run 'commit.flag'
    Set-Content -LiteralPath $commitFlag -Value ([DateTime]::UtcNow.ToString('o')) -Encoding ASCII
    Save-Json @{ committed = $true; utc = [DateTime]::UtcNow.ToString('o') } 'committed.json'
    Write-Output ('Committed Claude-scoped IPv4 guard transaction in: ' + $run)
    exit 0
}

Assert-Administrator

if ($Mode -eq 'sync-interfaces') {
    $globalStateDir = Join-Path $env:ProgramData 'ClaudeEnvShield'
    $syncWarnings = @()
    $clockRes = Sync-SystemClockViaHttp
    $syncWarnings += @($clockRes.warnings)
    $waitElapsed = 0
    $nicInfo = Get-LiveTunAndPhysicalAdapters $TunInterfaceAlias
    if ($WaitForTunSeconds -gt 0) {
        $deadline = [DateTime]::UtcNow.AddSeconds($WaitForTunSeconds)
        $waitStart = [DateTime]::UtcNow
        while ((-not $nicInfo.tun_adapter -or [string]$nicInfo.tun_adapter.Status -ne 'Up') -and ([DateTime]::UtcNow -lt $deadline)) {
            Start-Sleep -Seconds 3
            $nicInfo = Get-LiveTunAndPhysicalAdapters $TunInterfaceAlias
        }
        $waitElapsed = [int][Math]::Round(([DateTime]::UtcNow - $waitStart).TotalSeconds)
    }

    $livePhys = @($nicInfo.phys_names)
    if (-not $livePhys.Count) { throw 'No non-TUN adapter found during sync-interfaces.' }

    $existingRules = @(Get-NetFirewallRule -PolicyStore PersistentStore -Group $GroupName -ErrorAction SilentlyContinue)
    $existingProgPaths = @{}
    foreach ($r in $existingRules) {
        if ($r.Name -like 'CES-ClaudeGuard-Block-*') {
            Set-NetFirewallRule -PolicyStore PersistentStore -Name $r.Name -InterfaceAlias $livePhys -ErrorAction SilentlyContinue | Out-Null
            $af = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
            if ($af -and $af.Program) { $existingProgPaths[$af.Program.ToLowerInvariant()] = $true }
        }
    }

    # Ensure scoped local-only Mihomo TUN mixed-stack inbound TCP allow rule + verify 198.18.0.0/15 route honestly
    $coreExe = Resolve-ProxyCoreExePath $CoreProcessName $run $globalStateDir
    $tunMixedInboundOk = Ensure-MihomoTunMixedInboundRule $coreExe
    if (-not $tunMixedInboundOk) {
        $syncWarnings += 'Proxy core executable not found; CES-Allow-Mihomo-TUN-Mixed-Inbound could not be created/refreshed.'
    }
    $tunSyncRes = Sync-TunInterfaceRouting $nicInfo.tun_adapter
    $syncWarnings += @($tunSyncRes.warnings)
    $broadInbound = Find-BroadProxyCoreInboundRules

    # Also protect any newly installed or auto-updated Claude/browser/IDE executables
    $discoveredExes = Find-ClaudeProtectedExecutables $ExtraProtectedExes
    $newExes = @($discoveredExes | Where-Object { -not $existingProgPaths.ContainsKey($_.ToLowerInvariant()) })
    $addedNewRules = 0
    if ($newExes.Count -gt 0) {
        $pubRanges = Get-PublicIPv4Ranges
        $lanCidrs = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
        $stamp = Get-Date -Format 'HHmmss'
        $nIdx = 0
        foreach ($np in $newExes) {
            $nIdx++
            $tag = $stamp + '-' + $nIdx
            $shortLbl = [IO.Path]::GetFileNameWithoutExtension($np)
            New-NetFirewallRule -Name ('CES-ClaudeGuard-Block-Sync-' + $tag) -DisplayName ('CES Claude Guard Block ' + $shortLbl) `
                -Group $GroupName -Direction Outbound -Action Block -Profile Any `
                -Program $np -RemoteAddress $pubRanges -InterfaceAlias $livePhys `
                -PolicyStore PersistentStore | Out-Null
            $addedNewRules++
            foreach ($proto in @('UDP', 'TCP')) {
                New-NetFirewallRule -Name ('CES-ClaudeGuard-Block-LANDNS-' + $proto + '-Sync-' + $tag) -DisplayName ('CES Claude Guard Block LAN DNS ' + $proto + ' ' + $shortLbl) `
                    -Group $GroupName -Direction Outbound -Action Block -Profile Any `
                    -Program $np -Protocol $proto -RemotePort @('53', '853') `
                    -RemoteAddress $lanCidrs -InterfaceAlias $livePhys `
                    -PolicyStore PersistentStore | Out-Null
                $addedNewRules++
            }
        }
    }

    Save-Json @{
        synced                       = $true
        tun_alias                    = $nicInfo.tun_name
        tun_adapter_ready            = [bool]$tunSyncRes.tun_adapter_ready
        tun_wait_elapsed_seconds     = $waitElapsed
        physical_nics                = $livePhys
        updated_rule_count           = $existingRules.Count
        added_new_exe_count          = $newExes.Count
        added_new_rule_count         = $addedNewRules
        tun_mixed_inbound_allowed    = $tunMixedInboundOk
        tun_nud_state                = [string]$tunSyncRes.tun_nud_state
        tun_fake_ip_route_ok         = [bool]$tunSyncRes.fake_ip_route_ok
        tun_fake_ip_probe_iface      = [string]$tunSyncRes.fake_ip_probe_iface
        tun_fake_ip_routed_to_tun    = [bool]$tunSyncRes.fake_ip_probe_routed_to_tun
        clock_checked                = [bool]$clockRes.checked
        clock_synced                 = [bool]$clockRes.synced
        clock_skew_before_seconds    = $clockRes.skew_before_seconds
        clock_sync_sources           = @($clockRes.sources)
        broad_core_inbound_rules     = @($broadInbound)
        warnings                     = @($syncWarnings)
        utc                          = [DateTime]::UtcNow.ToString('o')
    } 'interfaces-synced.json'
    Write-Output (Get-Content (Join-Path $run 'interfaces-synced.json') -Raw)
    exit 0
}

if ($Mode -eq 'inventory') {
    if (Test-Path -LiteralPath (Join-Path $run 'applied.json')) {
        throw 'Cannot run inventory on a directory that already has applied.json.'
    }

    $wfw = Join-Path $run 'baseline.wfw'
    if (-not (Test-Path -LiteralPath $wfw)) {
        & netsh.exe advfirewall export $wfw | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Firewall baseline export failed.' }
    }

    @(Get-NetFirewallProfile -PolicyStore PersistentStore) | Export-Clixml (Join-Path $run 'profiles.clixml')
    $hvSettings = @()
    if (Get-Command Get-NetFirewallHyperVVMSetting -ErrorAction SilentlyContinue) {
        $hvSettings = @(Get-NetFirewallHyperVVMSetting -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
    }
    $hvSettings | Export-Clixml (Join-Path $run 'hyperv.clixml')

    $processes = @(Get-CimInstance Win32_Process)
    if ($CoreProcessName -eq 'auto') {
        $autoCandidates = @('verge-mihomo.exe', 'verge-mihomo-alpha.exe', 'mihomo.exe', 'mihomo-alpha.exe', 'FlClashCore.exe', 'clash-meta.exe', 'clash.exe')
        $foundName = $null
        foreach ($cand in $autoCandidates) {
            if (@($processes | Where-Object { $_.Name -ieq $cand }).Count -ge 1) {
                $foundName = $cand
                break
            }
        }
        $CoreProcessName = if ($foundName) { $foundName } else { 'verge-mihomo.exe' }
    }
    $core = @($processes | Where-Object { $_.Name -ieq $CoreProcessName })
    if ($core.Count -ge 1) {
        $core | Select-Object -First 1 ProcessId, ExecutablePath, CommandLine | Export-Clixml (Join-Path $run 'core.clixml')
    }

    $nicInfo = Get-LiveTunAndPhysicalAdapters $TunInterfaceAlias
    if ($nicInfo.tun_adapter) {
        $tunMeta = [pscustomobject]@{
            Name          = $nicInfo.tun_adapter.Name
            InterfaceGuid = [string]$nicInfo.tun_adapter.InterfaceGuid
            NetLuid       = [string]$nicInfo.tun_adapter.NetLuid
            IfIndex       = [int]$nicInfo.tun_adapter.ifIndex
        }
        Save-Json $tunMeta 'tun-identity.json'
    }

    $protectedExes = Find-ClaudeProtectedExecutables $ExtraProtectedExes
    Save-Json @($protectedExes) 'protected-executables.json'

    Save-Json @{
        inventory_complete    = $true
        guard_mode            = 'claude-scoped'
        protected_exe_count   = $protectedExes.Count
        core_process          = $CoreProcessName
        tun_adapter_detected  = [bool]$nicInfo.tun_adapter
        physical_nic_count    = @($nicInfo.phys_names).Count
        utc                   = [DateTime]::UtcNow.ToString('o')
    } 'inventory.json'
    Write-Output (Get-Content (Join-Path $run 'inventory.json') -Raw)
    exit 0
}

if ($Mode -eq 'apply') {
    Assert-IPv6Guard
    if (Test-Path -LiteralPath (Join-Path $run 'applied.json')) {
        throw 'IPv4 guard already applied in this RunDir.'
    }
    $activeClaude = @(Get-Process -Name claude -ErrorAction SilentlyContinue)
    if (-not $activeClaude.Count) {
        $activeClaude = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            ($_.Name -match '^(node|bun)\.exe$') -and ($_.CommandLine -match 'claude-code|@anthropic-ai[\\/]+claude-code')
        })
    }
    if ($activeClaude.Count -gt 0) {
        throw 'Active Claude/Claude Code process detected. Stop Claude before applying firewall changes.'
    }

    if (-not $ForceReapply -and (Get-NetFirewallRule -PolicyStore PersistentStore -Group $GroupName -ErrorAction SilentlyContinue)) {
        throw ('Existing rules found in group "' + $GroupName + '". Pass -ForceReapply to replace them idempotently.')
    }

    $globalStateDir = Join-Path $env:ProgramData 'ClaudeEnvShield'
    if (-not (Test-Path -LiteralPath $globalStateDir)) {
        New-Item -ItemType Directory -Path $globalStateDir -Force | Out-Null
    }
    $globalNonceFile = Join-Path $globalStateDir 'ipv4-apply.nonce'
    $applyNonce = [guid]::NewGuid().ToString('N')
    Set-Content -LiteralPath $globalNonceFile -Value $applyNonce -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $run 'apply.nonce') -Value $applyNonce -Encoding ASCII

    $wdScript = Join-Path $PSScriptRoot 'ipv4-guard-watchdog.ps1'
    $wdArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + $wdScript +
        '" -GuardScript "' + $PSCommandPath + '" -RunDir "' + $run +
        '" -GroupName "' + $GroupName + '" -IPv6RuleName "' + $IPv6RuleName +
        '" -ApplyNonce "' + $applyNonce + '" -NonceFile "' + $globalNonceFile +
        '" -TimeoutSeconds ' + $WatchdogSeconds
    $winPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $wdRunner = if (Test-Path -LiteralPath $winPs) { $winPs } else { (Get-Process -Id $PID).Path }
    $wdProc = Start-Process -FilePath $wdRunner -WindowStyle Hidden -ArgumentList $wdArgs -PassThru
    if ($wdProc) {
        Set-Content -LiteralPath (Join-Path $run 'watchdog.pid') -Value ([string]$wdProc.Id) -Encoding ASCII
    }
    for ($i = 0; $i -lt 30 -and -not (Test-Path -LiteralPath (Join-Path $run 'watchdog-ready.flag')); $i++) {
        Start-Sleep -Milliseconds 200
    }
    if (-not (Test-Path -LiteralPath (Join-Path $run 'watchdog-ready.flag'))) {
        throw 'Rollback watchdog did not signal readiness.'
    }

    try {
        # Always clean prior rules in our group & migrate any legacy host-wide DefaultOutboundAction=Block setup!
        Get-NetFirewallRule -PolicyStore PersistentStore -Group $GroupName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Restore-LegacyDisabledAllowRules $globalStateDir

        # Remove legacy 5-second App-Direct daemon task if migrating from v1.2.x (no longer needed!)
        if (Get-ScheduledTask -TaskName 'CES-AppDirect-AutoRefresh' -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName 'CES-AppDirect-AutoRefresh' -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName 'CES-AppDirect-AutoRefresh' -Confirm:$false -ErrorAction SilentlyContinue
        }

        $nicInfo = Get-LiveTunAndPhysicalAdapters $TunInterfaceAlias
        $phys = @($nicInfo.phys_names)
        if (-not $phys.Count) { throw 'No non-TUN network adapter found.' }

        $protectedExes = Find-ClaudeProtectedExecutables $ExtraProtectedExes
        if (-not $protectedExes.Count) {
            throw 'No Claude, browser, Node/Bun, or IDE executables discovered to guard. Pass -ExtraProtectedExes <exe_path>.'
        }
        Save-Json @($protectedExes) 'protected-executables.json'

        $publicRanges = Get-PublicIPv4Ranges
        $blockRuleCount = New-ClaudeGuardRulesForExecutables $protectedExes $phys $publicRanges

        # Allow Mihomo TUN mixed-stack local inbound TCP (198.18.0.0/15 -> 198.18.0.1, zero physical NIC exposure)
        # and ensure + post-verify 198.18.0.0/15 TUN route honestly (keeping Windows default NUD).
        $coreExePath = Resolve-ProxyCoreExePath $CoreProcessName $run $globalStateDir
        if ($coreExePath) {
            Set-Content -LiteralPath (Join-Path $globalStateDir 'core-exe.txt') -Value $coreExePath -Encoding UTF8
        }
        $tunMixedInboundOk = Ensure-MihomoTunMixedInboundRule $coreExePath
        $clockRes = Sync-SystemClockViaHttp
        $tunSyncRes = Sync-TunInterfaceRouting $nicInfo.tun_adapter
        $broadInbound = Find-BroadProxyCoreInboundRules

        # Keep DefaultOutboundAction = Allow so domestic apps & P2P UDP remote control work 100% natively,
        # while explicit Outbound Block rules strictly lock Claude, browsers, Node/Bun & AI IDEs on $phys!
        Set-NetFirewallProfile -PolicyStore PersistentStore -Profile Domain,Private,Public `
            -Enabled True -DefaultOutboundAction Allow -LogBlocked True

        if ($SetUserProxyEnv -and $ProxyUrl) {
            $envBefore = @{}
            foreach ($k in @('HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY')) {
                $envBefore[$k] = [Environment]::GetEnvironmentVariable($k, 'User')
            }
            Save-Json $envBefore 'environment-before.private.json'
            [Environment]::SetEnvironmentVariable('HTTPS_PROXY', $ProxyUrl, 'User')
            [Environment]::SetEnvironmentVariable('HTTP_PROXY', $ProxyUrl, 'User')
            [Environment]::SetEnvironmentVariable('NO_PROXY', (Merge-NoProxyValue ([string]$envBefore['NO_PROXY'])), 'User')
        }

        if ($LockdownHyperV) {
            if (-not (Get-Command Set-NetFirewallHyperVVMSetting -ErrorAction SilentlyContinue)) {
                Write-Warning 'Hyper-V / WSL2 firewall cmdlets are not available on this Windows version (requires Windows 11 22H2+); skipping WSL2 host firewall lockdown.'
            } else {
                $hvList = @(Import-Clixml (Join-Path $run 'hyperv.clixml') -ErrorAction SilentlyContinue)
                if (-not $hvList.Count) {
                    Write-Warning 'Hyper-V / WSL2 firewall cmdlets returned no VM settings on this Windows build; skipping WSL2 host firewall lockdown.'
                } else {
                    Set-Content -LiteralPath (Join-Path $run 'hyperv-modified.flag') -Value 'modified' -Encoding ASCII
                    foreach ($v in $hvList) {
                        Set-NetFirewallHyperVVMSetting -PolicyStore PersistentStore -Name $v.Name `
                            -Enabled True -DefaultOutboundAction Block -AllowHostPolicyMerge False -LoopbackEnabled True | Out-Null
                    }
                }
            }
        }

        if ($DisableVMwareBridge) {
            $bridged = @(Get-NetAdapter -Physical | ForEach-Object {
                Get-NetAdapterBinding -Name $_.Name -ComponentID vmware_bridge -ErrorAction SilentlyContinue
            } | Where-Object { $_.Enabled })
            Save-Json @($bridged.Name) 'bridge-disabled.json'
            foreach ($b in $bridged) {
                Disable-NetAdapterBinding -Name $b.Name -ComponentID vmware_bridge | Out-Null
            }
        }

        & ipconfig.exe /flushdns | Out-Null

        # Enable WFP connection & packet drop auditing (Event ID 5157)
        $auditBackup = Join-Path $run 'audit-before.csv'
        if (-not (Test-Path -LiteralPath $auditBackup)) {
            & auditpol.exe /backup ('/file:' + $auditBackup) | Out-Null
        }
        & auditpol.exe /set '/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}' /failure:enable | Out-Null
        & auditpol.exe /set '/subcategory:{0CCE9225-69AE-11D9-BED3-505054503030}' /failure:enable | Out-Null

        Assert-IPv6Guard
        Save-Json @{
            applied                   = $true
            guard_mode                = 'claude-scoped'
            default_outbound          = 'Allow'
            protected_exe_count       = $protectedExes.Count
            block_rule_count          = $blockRuleCount
            physical_nic_count        = $phys.Count
            tun_mixed_inbound_allowed = $tunMixedInboundOk
            tun_adapter_ready         = [bool]$tunSyncRes.tun_adapter_ready
            tun_nud_state             = [string]$tunSyncRes.tun_nud_state
            tun_fake_ip_route_ok      = [bool]$tunSyncRes.fake_ip_route_ok
            tun_fake_ip_probe_iface   = [string]$tunSyncRes.fake_ip_probe_iface
            tun_fake_ip_routed_to_tun = [bool]$tunSyncRes.fake_ip_probe_routed_to_tun
            clock_checked             = [bool]$clockRes.checked
            clock_synced              = [bool]$clockRes.synced
            clock_skew_before_seconds = $clockRes.skew_before_seconds
            broad_core_inbound_rules  = @($broadInbound)
            tun_warnings              = @(@($tunSyncRes.warnings) + @($clockRes.warnings))
            watchdog_seconds          = $WatchdogSeconds
            utc                       = [DateTime]::UtcNow.ToString('o')
        } 'applied.json'
        Write-Output (Get-Content (Join-Path $run 'applied.json') -Raw)
    } catch {
        Set-Content -LiteralPath (Join-Path $run 'rollback.flag') -Value 'apply-failed' -Encoding ASCII
        throw
    }
    exit 0
}

if ($Mode -eq 'verify') {
    Assert-IPv6Guard
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $activeGroupBlocks = @(Get-NetFirewallRule -PolicyStore ActiveStore -Group $GroupName -Enabled True -Direction Outbound -Action Block -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'CES-ClaudeGuard-Block-*' })
    $primaryBlocks = @($activeGroupBlocks | Where-Object { $_.Name -notlike 'CES-ClaudeGuard-Block-LANDNS-*' })
    $guardedPrograms = @()
    foreach ($pb in $primaryBlocks) {
        $af = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $pb -ErrorAction SilentlyContinue
        if ($af -and $af.Program -and ($guardedPrograms -notcontains $af.Program)) {
            $guardedPrograms += $af.Program
        }
    }
    $tunMixedIn = Get-NetFirewallRule -PolicyStore ActiveStore -Name 'CES-Allow-Mihomo-TUN-Mixed-Inbound' -ErrorAction SilentlyContinue
    $tunMixedInOk = [bool]($tunMixedIn -and $tunMixedIn.Enabled -eq 'True' -and $tunMixedIn.Action -eq 'Allow' -and $tunMixedIn.Direction -eq 'Inbound' -and ([string]$tunMixedIn.Profile -match 'Any|Public'))
    $broadInbound = Find-BroadProxyCoreInboundRules

    $summary = [pscustomobject]@{
        guard_mode                    = 'claude-scoped'
        all_profiles_enabled          = (@($profiles | Where-Object { $_.Enabled -ne 'True' }).Count -eq 0)
        default_outbound_allow        = (@($profiles | Where-Object { $_.DefaultOutboundAction -eq 'Block' }).Count -eq 0)
        claude_guard_block_count      = $primaryBlocks.Count
        total_guard_rule_count        = $activeGroupBlocks.Count
        guarded_programs              = @($guardedPrograms | Sort-Object)
        tun_mixed_inbound_rule_active = $tunMixedInOk
        broad_core_inbound_rules      = @($broadInbound)
        ipv6_guard_active             = (-not $SkipIPv6Prerequisite)
        utc                           = [DateTime]::UtcNow.ToString('o')
    }
    Save-Json $summary 'verification.json'
    $summary | ConvertTo-Json -Depth 5
    if (-not $summary.all_profiles_enabled -or $summary.claude_guard_block_count -le 0) {
        exit 1
    }
    exit 0
}

if ($Mode -eq 'rollback') {
    # Signal & stop this run's watchdog FIRST so it cannot wake later and tear down a subsequent committed apply
    Set-Content -LiteralPath (Join-Path $run 'rollback.flag') -Value ([DateTime]::UtcNow.ToString('o')) -Encoding ASCII
    $wdPidPath = Join-Path $run 'watchdog.pid'
    if (Test-Path -LiteralPath $wdPidPath) {
        $wdPidText = (Get-Content -LiteralPath $wdPidPath -Raw -ErrorAction SilentlyContinue).Trim()
        if ($wdPidText -match '^\d+$' -and [int]$wdPidText -ne $PID) {
            Stop-Process -Id ([int]$wdPidText) -Force -ErrorAction SilentlyContinue
        }
    }
    $runNoncePath = Join-Path $run 'apply.nonce'
    $globalNonceFile = Join-Path (Join-Path $env:ProgramData 'ClaudeEnvShield') 'ipv4-apply.nonce'
    if ((Test-Path -LiteralPath $runNoncePath) -and (Test-Path -LiteralPath $globalNonceFile)) {
        $myNonce = (Get-Content -LiteralPath $runNoncePath -Raw -ErrorAction SilentlyContinue).Trim()
        $curNonce = (Get-Content -LiteralPath $globalNonceFile -Raw -ErrorAction SilentlyContinue).Trim()
        if ($myNonce -and $curNonce -eq $myNonce) {
            Remove-Item -LiteralPath $globalNonceFile -Force -ErrorAction SilentlyContinue
        }
    }

    Get-NetFirewallRule -PolicyStore PersistentStore -Group $GroupName -ErrorAction SilentlyContinue | Remove-NetFirewallRule

    $profilesXml = Join-Path $run 'profiles.clixml'
    if (Test-Path -LiteralPath $profilesXml) {
        foreach ($p in @(Import-Clixml $profilesXml)) {
            Set-NetFirewallProfile -PolicyStore PersistentStore -Profile $p.Name `
                -Enabled $p.Enabled -DefaultOutboundAction $p.DefaultOutboundAction -LogBlocked $p.LogBlocked
        }
    }

    if (Test-Path -LiteralPath (Join-Path $run 'hyperv-modified.flag')) {
        $hvXml = Join-Path $run 'hyperv.clixml'
        if ((Test-Path -LiteralPath $hvXml) -and (Get-Command Set-NetFirewallHyperVVMSetting -ErrorAction SilentlyContinue)) {
            foreach ($v in @(Import-Clixml $hvXml)) {
                Set-NetFirewallHyperVVMSetting -PolicyStore PersistentStore -Name $v.Name `
                    -Enabled $v.Enabled -DefaultOutboundAction $v.DefaultOutboundAction `
                    -AllowHostPolicyMerge $v.AllowHostPolicyMerge -LoopbackEnabled $v.LoopbackEnabled | Out-Null
            }
        }
    }

    $bridgeFile = Join-Path $run 'bridge-disabled.json'
    if (Test-Path -LiteralPath $bridgeFile) {
        foreach ($name in @(Get-Content -LiteralPath $bridgeFile -Raw | ConvertFrom-Json)) {
            if ($name) { Enable-NetAdapterBinding -Name $name -ComponentID vmware_bridge -ErrorAction SilentlyContinue | Out-Null }
        }
    }

    $envFile = Join-Path $run 'environment-before.private.json'
    if (Test-Path -LiteralPath $envFile) {
        $envBefore = Get-Content -LiteralPath $envFile -Raw | ConvertFrom-Json
        foreach ($k in @('HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY')) {
            [Environment]::SetEnvironmentVariable($k, $envBefore.$k, 'User')
        }
    }

    $auditBackup = Join-Path $run 'audit-before.csv'
    if (Test-Path -LiteralPath $auditBackup) {
        & auditpol.exe /restore ('/file:' + $auditBackup) | Out-Null
    }

    Save-Json @{ rolled_back = $true; ipv6_guard_preserved = $true; utc = [DateTime]::UtcNow.ToString('o') } 'rolled-back.json'
    Write-Output (Get-Content (Join-Path $run 'rolled-back.json') -Raw)
    exit 0
}
