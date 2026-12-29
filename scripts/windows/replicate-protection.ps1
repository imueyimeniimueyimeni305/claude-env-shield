#Requires -Version 5.1
<#
.SYNOPSIS
  Unified zero-manual-step Windows protection bootstrapper for claude-env-shield (v1.5.2).

.DESCRIPTION
  Deploys ONE unified, zero-friction, fail-closed standard for any Windows PC
  (local or remote via UU Remote / ToDesk / Sunlogin / RDP):
    0) Verifies Admin privileges, checks no active Claude process is running,
       auto-discovers your Clash/Mihomo client, proxy groups, listener port, and
       TUN adapter, and warns on conflicting game accelerators / domestic browsers.
    1) Pins PROCESS-PATH DIRECT rules ONLY for running remote-control apps (plus any
       optional custom presets) so their UDP/443 relays skip Clash global QUIC reject.
    2) Captures firewall baseline and discovers all Claude, browser, Node/Bun & AI IDE
       executables to guard on physical NICs.
    3) Auto-hardens Clash/Mihomo (tun.stack=mixed, pinned residential AI/antifraud/STUN
       domains at top, dedicated 127.0.0.1:7898 listener, preserving GEOIP,CN,DIRECT
       so all domestic apps & child processes route DIRECT natively) and hot-reloads.
    4) Aligns OS timezone, disables Windows physical Location Services (preventing
       Wi-Fi BSSID coordinate leaks), and applies Claude Code telemetry opt-out +
       permissions.deny domestic/sensitive directory isolation + dedicated proxy.
    5) Applies public IPv6 block + unified Claude-scoped IPv4 physical-NIC block
       (keeping DefaultOutboundAction=Allow so domestic apps & P2P UDP remote control
       run 100% natively without lockout or a 5-second learning daemon), verifies
       ActiveStore + live probes, commits, and registers reboot/update auto-sync.
    6) Runs final redacted 0-100 `ces doctor --run-probes` report.
#>
[CmdletBinding()]
param(
    [string]$RunDir = '',

    [string]$ClashDir = '',

    [string]$ResidentialGroup = 'auto',

    [string]$UpstreamGroup = 'auto',

    [string]$ProxyUrl = 'auto',

    [int]$ListenerPort = 0,

    [string]$TargetTimezone = '',

    [string]$TargetCulture = '',

    [int]$TargetGeoId = 0,

    [string]$TargetBrowserLang = 'en-US',

    [string]$AppDirectPresets = '',

    [string[]]$ExtraAppDirectExes = @(),

    [string[]]$ExtraProtectedExes = @(),

    [string[]]$ManagementIPs = @(),

    [string[]]$ManagementProcessNames = @(),

    [string]$CoreProcessName = 'auto',

    [string]$TunInterfaceAlias = 'auto',

    [string]$ProtectedDataDir = '',

    [string]$PythonExe = 'python',

    [switch]$SingleHop,

    [switch]$IncludeRdpManagement,

    [switch]$LockdownHyperV,

    [switch]$DisableVMwareBridge,

    [switch]$AllowPrivateLan,

    [switch]$AlignLocaleEnUs,

    [switch]$ResolveDomainHops,

    [switch]$SkipTimezoneAlign,

    [switch]$SkipFirewall,

    [switch]$SkipAppDirectDaemon,

    [switch]$NoAutoProtectRemoteControl,

    [switch]$AutoCommit,

    [switch]$KeepLocationServices,

    [switch]$SkipBrowserLangAlign,

    [switch]$SkipClashHarden,

    [switch]$CleanBrowserResidues,

    [switch]$AutoIncludeDetectedDomesticApps
)

$ErrorActionPreference = 'Stop'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run replicate-protection.ps1 from an Administrator PowerShell window.'
    }
}

function Invoke-Checked([string]$Exe, [string[]]$Args, [string]$Label) {
    Write-Host ('[CES] ' + $Label + ' ...') -ForegroundColor Cyan
    & $Exe @Args
    if ($LASTEXITCODE -ne 0) {
        throw ($Label + ' failed with exit code ' + $LASTEXITCODE)
    }
}

function Lock-AdminOnlyAcl([string]$TargetPath, [switch]$IsDirectory) {
    # Break inheritance and strip Authenticated Users / CREATOR OWNER / non-admin Modify rights
    # using language-neutral Windows well-known SIDs:
    #   *S-1-5-18      = NT AUTHORITY\SYSTEM
    #   *S-1-5-32-544  = BUILTIN\Administrators
    #   *S-1-5-32-545  = BUILTIN\Users (Read & Execute ONLY — zero Write/Modify/Rename!)
    if (-not (Test-Path -LiteralPath $TargetPath)) {
        throw ('Cannot lock ACL on missing path: ' + $TargetPath)
    }
    if ($IsDirectory) {
        & icacls.exe $TargetPath /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    } else {
        & icacls.exe $TargetPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-545:RX' | Out-Null
    }
    if ($LASTEXITCODE -ne 0) {
        throw ('Failed to enforce admin-only ACL on: ' + $TargetPath)
    }
}

function Find-RunningProxyCore {
    $candidates = @(
        'verge-mihomo.exe',
        'verge-mihomo-alpha.exe',
        'mihomo.exe',
        'mihomo-alpha.exe',
        'FlClashCore.exe',
        'clash-meta.exe',
        'clash.exe'
    )
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    foreach ($name in $candidates) {
        $hit = $procs | Where-Object { $_.Name -ieq $name } | Select-Object -First 1
        if ($hit) { return $hit }
    }
    return $null
}

function Find-RunningRemoteControl {
    $remoteExeNames = @(
        'GameViewer.exe',
        'GameViewerServer.exe',
        'GameViewerService.exe',
        'GameViewerHealth.exe',
        'UURemote.exe',
        'UURemoteService.exe',
        'ToDesk.exe',
        'ToDesk_Service.exe',
        'AweSun.exe',
        'awesun_guard.exe',
        'SunloginClient.exe',
        'rustdesk.exe',
        'AnyDesk.exe',
        'TeamViewer.exe',
        'TeamViewer_Service.exe',
        'parsecd.exe',
        'pservice.exe',
        'sunshine.exe'
    )
    $found = @()
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    foreach ($p in $procs) {
        if ($p.Name -and ($remoteExeNames -contains $p.Name)) {
            if ($found -notcontains $p.Name) { $found += [string]$p.Name }
        }
    }
    $hasRdp = [bool](Get-NetTCPConnection -State Established -LocalPort 3389 -ErrorAction SilentlyContinue | Select-Object -First 1)
    if ($hasRdp -and ($found -notcontains 'RDP:3389')) {
        $found += 'RDP:3389'
    }
    return @{
        active    = ($found.Count -gt 0)
        processes = $found
        has_rdp   = $hasRdp
    }
}

function Merge-UniqueTokens([string[]]$A, [string[]]$B) {
    $seen = @{}
    $out = @()
    foreach ($raw in (@($A) + @($B))) {
        if (-not $raw) { continue }
        foreach ($tok in ([string]$raw -split ',')) {
            $s = $tok.Trim()
            if (-not $s) { continue }
            $low = $s.ToLowerInvariant()
            if (-not $seen.ContainsKey($low)) {
                $seen[$low] = $true
                $out += $s
            }
        }
    }
    return $out
}

Assert-Administrator

# Fail fast BEFORE mutating any files if Claude / Claude Code is currently running
$activeClaude = @(Get-Process -Name claude -ErrorAction SilentlyContinue)
if (-not $activeClaude.Count) {
    $activeClaude = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -match '^(node|bun)\.exe$') -and ($_.CommandLine -match 'claude-code|@anthropic-ai[\\/]+claude-code')
    })
}
if ($activeClaude.Count -gt 0) {
    throw 'Active Claude / Claude Code process detected. Close all Claude sessions before running replicate-protection.ps1.'
}

if (-not $ProtectedDataDir) {
    $ProtectedDataDir = Join-Path $env:ProgramData 'ClaudeEnvShield'
}

if ($AlignLocaleEnUs) {
    if (-not $TargetCulture) { $TargetCulture = 'en-US' }
    if ($TargetGeoId -le 0) { $TargetGeoId = 244 }
}

# Preflight: add repo src/ to PYTHONPATH for zero-install ZIP runs, resolve PythonExe & verify package
$repoSrcDir = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'src'
if (Test-Path -LiteralPath $repoSrcDir -PathType Container) {
    $env:PYTHONPATH = if ($env:PYTHONPATH) { $repoSrcDir + ';' + $env:PYTHONPATH } else { $repoSrcDir }
}
$resolvedPython = (Get-Command $PythonExe -ErrorAction Stop).Source
$PythonExe = $resolvedPython
$verOut = & $PythonExe -m claude_env_shield --version 2>&1
if ($LASTEXITCODE -ne 0) {
    throw ('claude-env-shield is not importable from PythonExe (' + $PythonExe + '). Run `pip install -e .` first or pass -PythonExe <path>.')
}
Write-Host ('[CES] Preflight OK: ' + ($verOut | Select-Object -First 1) + ' (' + $PythonExe + ')') -ForegroundColor Green

# Step 0: Auto-discover local Clash/Mihomo topology & audit conflicting apps
$initArgs = @('-m', 'claude_env_shield', 'init', '--save')
if ($ClashDir) { $initArgs += @('--clash-dir', $ClashDir) }
if ($ResidentialGroup -and $ResidentialGroup -ne 'auto') { $initArgs += @('--residential-group', $ResidentialGroup) }
if (-not $SingleHop -and $UpstreamGroup -and $UpstreamGroup -ne 'auto') { $initArgs += @('--upstream-group', $UpstreamGroup) }
if ($ProxyUrl -and $ProxyUrl -ne 'auto') { $initArgs += @('--proxy-url', $ProxyUrl) }
$initRaw = & $PythonExe @initArgs
if ($LASTEXITCODE -ne 0) {
    throw 'Auto-discovery via `ces init --save` failed.'
}
$initData = ($initRaw -join "`n") | ConvertFrom-Json
$resolved = $initData.resolved

$savedPresets = if ($resolved.app_direct_presets) { @($resolved.app_direct_presets) } else { @() }
$savedExtras = if ($resolved.app_direct_extra_exes) { @($resolved.app_direct_extra_exes) } else { @() }
$effectivePresets = Merge-UniqueTokens $savedPresets @($AppDirectPresets)
$effectiveExtraExes = Merge-UniqueTokens $savedExtras $ExtraAppDirectExes

# Warn on active TUN-conflicting game/network accelerators and domestic/embedded browsers
$confAudit = $initData.conflicting_apps_audit
if ($confAudit) {
    $runAccels = if ($confAudit.running_accelerators) { @($confAudit.running_accelerators) } else { @() }
    if ($runAccels.Count -gt 0) {
        Write-Warning ('Running network/game accelerator(s) detected (' + ($runAccels -join ', ') + '). Close them to prevent Clash TUN/DNS conflicts and IP leaks!')
    }
    $runDomBr = if ($confAudit.running_domestic_browsers) { @($confAudit.running_domestic_browsers) } else { @() }
    if ($runDomBr.Count -gt 0) {
        Write-Host ('[CES] REMINDER (Browser Isolation): Domestic/embedded browser(s) running (' + ($runDomBr -join ', ') + '). NEVER open claude.ai inside them; use `ces browser launch --slot <name>`.') -ForegroundColor Yellow
    }
    $runSec = if ($confAudit.running_security_suites) { @($confAudit.running_security_suites) } else { @() }
    if ($runSec.Count -gt 0) {
        Write-Host ('[CES] REMINDER (Security Suite): Security software detected (' + ($runSec -join ', ') + '). If it prompts during Windows Firewall updates, click Allow/Permit so CES rules apply cleanly.') -ForegroundColor Yellow
    }
}

$remoteInfo = Find-RunningRemoteControl
if ($remoteInfo.active -and -not $NoAutoProtectRemoteControl) {
    Write-Host ('[CES] Active remote-control detected (' + ($remoteInfo.processes -join ', ') + '). Unified Claude-scoped firewall keeps remote control 100% native & unblocked.') -ForegroundColor Green
}

if (-not $ClashDir -and $resolved.clash_dir) { $ClashDir = [string]$resolved.clash_dir }
$runtimeYaml = if ($resolved.runtime_yaml) { [string]$resolved.runtime_yaml } elseif ($ClashDir) { Join-Path $ClashDir 'clash-verge.yaml' } else { '' }
if (-not $runtimeYaml -or -not (Test-Path -LiteralPath $runtimeYaml)) {
    throw ('Clash/Mihomo runtime YAML not found (if elevated via a separate Admin account, pass -ClashDir <user_clash_dir>). Checked: ' + $runtimeYaml)
}

if ($ResidentialGroup -eq 'auto') { $ResidentialGroup = [string]$resolved.residential_group }
if ($SingleHop -or $UpstreamGroup -eq '') {
    $UpstreamGroup = ''
} elseif ($UpstreamGroup -eq 'auto') {
    $UpstreamGroup = if ($resolved.upstream_group) { [string]$resolved.upstream_group } else { '' }
}
$isSingleHop = ($SingleHop -or (-not $UpstreamGroup))

$effectiveListenerPort = if ($ListenerPort -gt 0) {
    $ListenerPort
} elseif ($resolved.listener_port) {
    [int]$resolved.listener_port
} else {
    7898
}

if ($ProxyUrl -eq 'auto') {
    $lScheme = if ($resolved.topology -and $resolved.topology.listener_scheme) { [string]$resolved.topology.listener_scheme } else { 'http' }
    $ProxyUrl = $lScheme + '://127.0.0.1:' + $effectiveListenerPort
}
if ($TunInterfaceAlias -eq 'auto') { $TunInterfaceAlias = if ($resolved.tun_interface) { [string]$resolved.tun_interface } else { 'Meta' } }

$availableGroups = @($resolved.discovered_groups)
if ($availableGroups.Count -gt 0 -and $ResidentialGroup -and ($availableGroups -notcontains $ResidentialGroup)) {
    throw ('ResidentialGroup "' + $ResidentialGroup + '" was not found in runtime YAML. Available proxy-groups: ' + ($availableGroups -join ', '))
}

$runningCore = $null
if ($CoreProcessName -eq 'auto') {
    $runningCore = Find-RunningProxyCore
    $CoreProcessName = if ($runningCore) { [string]$runningCore.Name } else { 'verge-mihomo.exe' }
} else {
    $runningCore = Get-CimInstance Win32_Process -Filter ("Name='" + $CoreProcessName + "'") -ErrorAction SilentlyContinue | Select-Object -First 1
}

Write-Host ('[CES] Discovered topology: client=' + $resolved.proxy_client + ' | residential=' + $ResidentialGroup + ' | upstream=' + ($(if ($isSingleHop) { '(single-hop)' } else { $UpstreamGroup })) + ' | proxy=' + $ProxyUrl + ' | tun=' + $TunInterfaceAlias + ' | core=' + $CoreProcessName) -ForegroundColor Green

if (-not $RunDir) {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $RunDir = Join-Path $repoRoot ('runs\replicate-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
if (-not (Test-Path -LiteralPath $RunDir)) {
    New-Item -ItemType Directory -Path $RunDir -Force | Out-Null
}
if (-not (Test-Path -LiteralPath $ProtectedDataDir)) {
    New-Item -ItemType Directory -Path $ProtectedDataDir -Force | Out-Null
}

# Step 1: Pin PROCESS-PATH DIRECT rules for active remote-control apps (plus any optional custom presets)
# so their UDP/443 relays skip Clash's global QUIC UDP/443 REJECT rule; all other domestic traffic
# automatically routes DIRECT via preserved GEOIP,CN,DIRECT + mixed TUN stack!
$policyPath = Join-Path $ProtectedDataDir 'app-direct-policy.json'
$hasPolicy = $false
$shouldPinProcessDirect = ($effectivePresets.Count -gt 0) -or ($effectiveExtraExes.Count -gt 0) -or ($remoteInfo.active -and -not $NoAutoProtectRemoteControl)
if ($shouldPinProcessDirect) {
    $initPolicyArgs = @('-m', 'claude_env_shield', 'app-direct', 'init', '--policy', $policyPath)
    if ($effectivePresets.Count -gt 0) { $initPolicyArgs += @('--presets', ($effectivePresets -join ',')) }
    foreach ($ex in $effectiveExtraExes) { $initPolicyArgs += @('--extra-exe', $ex) }
    if (-not $NoAutoProtectRemoteControl) { $initPolicyArgs += '--auto-detect-remote' }
    Invoke-Checked $PythonExe $initPolicyArgs 'Pinning remote-control / optional PROCESS-PATH DIRECT rules'
    if (Test-Path -LiteralPath $policyPath) {
        $polObj = Get-Content -LiteralPath $policyPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($polObj.trusted_binaries -and @($polObj.trusted_binaries).Count -gt 0) {
            $hasPolicy = $true
        }
    }
}

# Step 2: Snapshot firewall baseline & discover protected Claude/browser/Node/IDE binaries
$v6Script = Join-Path $PSScriptRoot 'ipv6-guard.ps1'
$v4Script = Join-Path $PSScriptRoot 'ipv4-guard.ps1'
$allManagementIPs = @($ManagementIPs | Where-Object { $_ -and $_.Trim() })

if (-not $SkipFirewall) {
    $invParams = @{
        Mode              = 'inventory'
        RunDir            = $RunDir
        CoreProcessName   = $CoreProcessName
        TunInterfaceAlias = $TunInterfaceAlias
    }
    if ($ExtraProtectedExes.Count -gt 0) { $invParams.ExtraProtectedExes = $ExtraProtectedExes }
    & $v4Script @invParams
    if ($LASTEXITCODE -ne 0) { throw 'IPv4 guard inventory failed.' }
}

# Step 3: Optionally resolve domain first-hops & auto-harden active Clash/Mihomo JS/YAML (tun.stack=mixed, CN DIRECT)
if ($SkipClashHarden) {
    Write-Host '[CES] Skipping Clash/Mihomo hardening (-SkipClashHarden specified).' -ForegroundColor Yellow
} else {
    if ($ResolveDomainHops) {
        $planArgs = @(
            '-m', 'claude_env_shield', 'guard-plan',
            '--clash-yaml', $runtimeYaml,
            '--residential-group', $ResidentialGroup,
            '--out-dir', $RunDir,
            '--resolve-domain-hops'
        )
        if ($isSingleHop) { $planArgs += '--single-hop' } else { $planArgs += @('--upstream-group', $UpstreamGroup) }
        Invoke-Checked $PythonExe $planArgs 'Resolving domain-based first-hop hosts'
    }

    $hardenArgs = @(
        '-m', 'claude_env_shield', 'clash-harden',
        '--clash-dir', $ClashDir,
        '--residential-group', $ResidentialGroup,
        '--listener-port', [string]$effectiveListenerPort,
        '--apply'
    )
    if ($isSingleHop) {
        $hardenArgs += '--single-hop'
    } else {
        $hardenArgs += @('--upstream-group', $UpstreamGroup)
    }
    foreach ($mip in $allManagementIPs) { $hardenArgs += @('--management-ip', $mip) }
    if ($hasPolicy) { $hardenArgs += @('--app-direct-policy', $policyPath) }
    if ($ResolveDomainHops) { $hardenArgs += @('--hosts-from-plan', $RunDir) }
    Invoke-Checked $PythonExe $hardenArgs 'Auto-hardening Clash/Mihomo (tun.stack=mixed, pinned Claude exit, CN DIRECT) & hot-reloading'
}

# Step 4: Timezone & regional alignment + disable Windows Location Services + Claude privacy & directory isolation
if (-not $SkipTimezoneAlign) {
    if ($TargetTimezone) {
        Invoke-Checked $PythonExe @('-m', 'claude_env_shield', 'align', '--tz', $TargetTimezone, '--apply') 'Aligning OS timezone'
    } else {
        Write-Host '[CES] Auto-aligning OS timezone to current exit IP (--from-proxy) ...' -ForegroundColor Cyan
        & $PythonExe -m claude_env_shield align --from-proxy --proxy-url $ProxyUrl --apply
        if ($LASTEXITCODE -ne 0) {
            Write-Warning 'Auto timezone alignment from exit IP failed; pass -TargetTimezone <IANA_TZ> to align explicitly.'
        }
    }
}
if ($TargetCulture) {
    Write-Host ('[CES] Aligning Windows regional culture to ' + $TargetCulture + ' ...') -ForegroundColor Cyan
    Set-Culture $TargetCulture
}
if ($TargetGeoId -gt 0) {
    Write-Host ('[CES] Aligning Windows home location GeoId to ' + $TargetGeoId + ' ...') -ForegroundColor Cyan
    Set-WinHomeLocation -GeoId $TargetGeoId
}
$locInfo = $initData.location_services
if (-not $KeepLocationServices) {
    $needsLocDisable = $false
    if ($locInfo -and $locInfo.available) {
        if ($locInfo.location_enabled -or ($locInfo.machine_consent -ne 'Deny') -or ($locInfo.user_consent -ne 'Deny') -or ($locInfo.lfsvc_start_type -ne 4)) {
            $needsLocDisable = $true
        }
    }
    if ($needsLocDisable) {
        Invoke-Checked $PythonExe @('-m', 'claude_env_shield', 'privacy', 'disable-location', '--apply') 'Disabling Windows physical Location Services (HKCU + HKLM + lfsvc)'
    } elseif ($locInfo -and $locInfo.available) {
        Write-Host '[CES] Verified Windows physical Location Services (HKCU + HKLM + lfsvc) is already OFF.' -ForegroundColor Green
    }
}
$privArgs = @('-m', 'claude_env_shield', 'privacy', 'apply')
if ($ProxyUrl -and $ProxyUrl -ne 'direct') {
    $privArgs += @('--proxy-url', $ProxyUrl)
}
Invoke-Checked $PythonExe $privArgs 'Applying Claude Code privacy, directory isolation (permissions.deny) & dedicated proxy settings'

if ($CleanBrowserResidues) {
    Write-Host '[CES] Cleaning Claude & anti-fraud browser site storage & SQLite traces (backed up with SHA-256) ...' -ForegroundColor Cyan
    & $PythonExe -m claude_env_shield clean --scopes browser --apply
    & $PythonExe -m claude_env_shield browser clean-traces --include-antifraud --apply
}

if (-not $SkipBrowserLangAlign -and $TargetBrowserLang) {
    Write-Host ('[CES] Aligning ALL installed browsers (Chrome/Edge/Firefox/Brave/Vivaldi/Opera/Arc/slots) to ' + $TargetBrowserLang + ' ...') -ForegroundColor Cyan
    $brLangRaw = & $PythonExe -m claude_env_shield browser align-lang --lang $TargetBrowserLang --browser all --skip-running --apply
    if ($LASTEXITCODE -eq 0 -and $brLangRaw) {
        try {
            $brLangObj = ($brLangRaw -join "`n") | ConvertFrom-Json
            Write-Host ('[CES] Browser language alignment updated ' + $brLangObj.updated_count + ' config file(s).') -ForegroundColor Green
            $skippedBr = @($brLangObj.skipped_running_browsers)
            if ($skippedBr.Count -gt 0) {
                Write-Warning ('Running browser(s) skipped during English alignment (' + ($skippedBr -join ', ') + '). Close them and run: ces browser align-lang --lang ' + $TargetBrowserLang + ' --apply')
            }
        } catch { }
    }
}

# Step 5: Apply IPv6 block + Unified Claude-Scoped IPv4 physical-NIC block (DefaultOutboundAction=Allow!)
if (-not $SkipFirewall) {
    $existingV6Active = Get-NetFirewallRule -Name 'CES-Block-Public-IPv6-Direct' -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    $existingV6Persist = Get-NetFirewallRule -Name 'CES-Block-Public-IPv6-Direct' -PolicyStore PersistentStore -ErrorAction SilentlyContinue
    $existingV6DnsUdp = Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-DNS-UDP' -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    $existingV6DnsTcp = Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-DNS-TCP' -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    $existingV6Ula = Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-ULA' -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    $v6AddrOk = $false
    if ($existingV6Persist -and $existingV6Persist.Enabled -eq 'True' -and $existingV6Persist.Action -eq 'Block' -and $existingV6Persist.Direction -eq 'Outbound') {
        $v6Addrs = @((Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $existingV6Persist -ErrorAction SilentlyContinue).RemoteAddress)
        $v6AddrOk = (
            $v6Addrs -contains '2000::/3' -and
            $v6Addrs -contains '64:ff9b::/96' -and
            $v6Addrs -contains '64:ff9b:1::/48' -and
            $v6Addrs -contains 'fec0::/10' -and
            $v6Addrs -contains 'ff00::/8'
        )
    }
    $fwProfsActive = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
    $allProfsOn = ($fwProfsActive.Count -gt 0 -and @($fwProfsActive | Where-Object { $_.Enabled -ne 'True' }).Count -eq 0)
    $v6TcpPorts = if ($existingV6DnsTcp) { @((Get-NetFirewallPortFilter -AssociatedNetFirewallRule $existingV6DnsTcp -ErrorAction SilentlyContinue).RemotePort) } else { @() }
    $v6DnsOk = [bool]($existingV6DnsUdp -and $existingV6DnsUdp.Enabled -eq 'True' -and $existingV6DnsTcp -and $existingV6DnsTcp.Enabled -eq 'True' -and ($v6TcpPorts -contains '443') -and $existingV6Ula -and $existingV6Ula.Enabled -eq 'True')
    if ($existingV6Active -and $existingV6Active.Enabled -eq 'True' -and $v6AddrOk -and $v6DnsOk -and $allProfsOn) {
        Write-Host '[CES] Verified existing IPv6 public-egress + local-DNS guard; preserving rules.' -ForegroundColor Yellow
        & netsh.exe interface teredo set state disabled | Out-Null
        & netsh.exe interface 6to4 set state disabled | Out-Null
        & netsh.exe interface isatap set state disabled | Out-Null
    } else {
        & $v6Script -Mode apply -RunDir $RunDir -ProxyUrl $ProxyUrl -DisableTeredo -ForceReapply
        if ($LASTEXITCODE -ne 0) { throw 'IPv6 guard apply failed (auto-rolled back).' }
        & $v6Script -Mode commit -RunDir $RunDir
    }

    $applyParams = @{
        Mode              = 'apply'
        RunDir            = $RunDir
        ProxyUrl          = $ProxyUrl
        CoreProcessName   = $CoreProcessName
        TunInterfaceAlias = $TunInterfaceAlias
        ForceReapply      = $true
    }
    if ($ExtraProtectedExes.Count -gt 0) { $applyParams.ExtraProtectedExes = $ExtraProtectedExes }
    if ($LockdownHyperV) { $applyParams.LockdownHyperV = $true }
    if ($DisableVMwareBridge) { $applyParams.DisableVMwareBridge = $true }
    & $v4Script @applyParams
    if ($LASTEXITCODE -ne 0) { throw 'Claude-scoped IPv4 guard apply failed (watchdog rolling back).' }

    & $v4Script -Mode verify -RunDir $RunDir -TunInterfaceAlias $TunInterfaceAlias
    if ($LASTEXITCODE -ne 0) {
        & $v4Script -Mode rollback -RunDir $RunDir -SkipIPv6Prerequisite
        throw 'Claude-scoped IPv4 guard verification failed; rolled back safely.'
    }

    Write-Host '[CES] Verifying HTTP proxy + STUN UDP + DNS/QUIC + IPv6 block ...' -ForegroundColor Cyan
    & $PythonExe -m claude_env_shield probe --proxy-url $ProxyUrl
    if ($LASTEXITCODE -ne 0) {
        & $v4Script -Mode rollback -RunDir $RunDir -SkipIPv6Prerequisite
        throw 'Network probe verification failed; rolled back IPv4 guard safely.'
    }

    & $v4Script -Mode commit -RunDir $RunDir
    if ($LASTEXITCODE -ne 0) { throw 'IPv4 guard commit failed.' }

    # Stage sync scripts into admin-locked %ProgramData%\ClaudeEnvShield\scripts\ so the SYSTEM
    # scheduled task NEVER executes a script inside a user-writable directory (eliminates LPE!).
    # Lock ALL THREE levels (parent root, scripts dir, and every staged script file) to remove
    # inherited Authenticated Users:(M) rename/replace rights from %ProgramData%.
    if (-not (Test-Path -LiteralPath $ProtectedDataDir)) {
        New-Item -ItemType Directory -Path $ProtectedDataDir -Force | Out-Null
    }
    $stagedScriptsDir = Join-Path $ProtectedDataDir 'scripts'
    if (-not (Test-Path -LiteralPath $stagedScriptsDir)) {
        New-Item -ItemType Directory -Path $stagedScriptsDir -Force | Out-Null
    }
    Lock-AdminOnlyAcl -TargetPath $ProtectedDataDir -IsDirectory
    Lock-AdminOnlyAcl -TargetPath $stagedScriptsDir -IsDirectory

    $stagedV4Script = Join-Path $stagedScriptsDir 'ipv4-guard.ps1'
    if ([IO.Path]::GetFullPath($v4Script) -ine [IO.Path]::GetFullPath($stagedV4Script)) {
        Copy-Item -LiteralPath $v4Script -Destination $stagedV4Script -Force
    }
    Lock-AdminOnlyAcl -TargetPath $stagedV4Script

    foreach ($auxName in @('ipv4-guard-watchdog.ps1', 'ipv6-guard.ps1')) {
        $auxSrc = Join-Path (Split-Path -Parent $v4Script) $auxName
        if (Test-Path -LiteralPath $auxSrc -PathType Leaf) {
            $auxDst = Join-Path $stagedScriptsDir $auxName
            if ([IO.Path]::GetFullPath($auxSrc) -ine [IO.Path]::GetFullPath($auxDst)) {
                Copy-Item -LiteralPath $auxSrc -Destination $auxDst -Force
            }
            Lock-AdminOnlyAcl -TargetPath $auxDst
        }
    }

    # Register lightweight SYSTEM boot/logon sync task pointing ONLY to the ACL-locked ProgramData script
    # Uses -WaitForTunSeconds 60 so cold reboots wait cleanly for late-starting Clash TUN adapters before verifying routes.
    $syncTaskName = 'CES-Sync-Firewall-Interfaces'
    $winPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $taskRunner = if (Test-Path -LiteralPath $winPs) { $winPs } else { 'powershell.exe' }
    $syncAction = New-ScheduledTaskAction -Execute $taskRunner -Argument (
        '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $stagedV4Script + '" -Mode sync-interfaces -RunDir "' + $ProtectedDataDir + '" -TunInterfaceAlias "' + $TunInterfaceAlias + '" -WaitForTunSeconds 60'
    )
    $syncTriggerBoot = New-ScheduledTaskTrigger -AtStartup
    $syncTriggerBoot.Delay = 'PT30S'
    $syncTriggerLogon = New-ScheduledTaskTrigger -AtLogOn
    $syncTriggerLogon.Delay = 'PT15S'
    $syncPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $syncSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName $syncTaskName -Action $syncAction -Trigger @($syncTriggerBoot, $syncTriggerLogon) -Principal $syncPrincipal -Settings $syncSettings -Force | Out-Null
    Write-Host ('[CES] Staged ACL-locked SYSTEM sync task (' + $syncTaskName + ') -> ' + $stagedV4Script) -ForegroundColor Green
}

# Step 6: Refresh saved config & run final 0-100 health check
$finalInitArgs = @('-m', 'claude_env_shield', 'init', '--clash-dir', $ClashDir, '--residential-group', $ResidentialGroup, '--proxy-url', $ProxyUrl, '--save')
if (-not $isSingleHop -and $UpstreamGroup) { $finalInitArgs += @('--upstream-group', $UpstreamGroup) }
if ($effectivePresets.Count -gt 0) { $finalInitArgs += @('--app-direct-presets', ($effectivePresets -join ',')) }
foreach ($ex in $effectiveExtraExes) { $finalInitArgs += @('--app-direct-extra-exe', $ex) }
& $PythonExe @finalInitArgs | Out-Null

Write-Host '[CES] Running final 0-100 health check ...' -ForegroundColor Green
& $PythonExe -m claude_env_shield doctor --clash-dir $ClashDir --residential-group $ResidentialGroup --listener-port $effectiveListenerPort --run-probes --proxy-url $ProxyUrl

$manualOut = Join-Path $RunDir 'Claude-Env-Shield-Manual.html'
try {
    & $PythonExe -m claude_env_shield manual --output $manualOut --run-dir $RunDir | Out-Null
    if (Test-Path -LiteralPath $manualOut) {
        Write-Host ('[CES] Offline interactive HTML handbook generated: ' + $manualOut) -ForegroundColor Cyan
    }
} catch { }

Write-Host ('[CES] Unified protection setup complete. Artifacts & backups saved in: ' + $RunDir) -ForegroundColor Green
if (-not $SkipFirewall) {
    Write-Host '[CES] Full rollback commands (run as Administrator if you ever need to revert):' -ForegroundColor Yellow
    Write-Host ('  .\scripts\windows\ipv4-guard.ps1 -Mode rollback -RunDir "' + $RunDir + '"') -ForegroundColor Yellow
    Write-Host ('  .\scripts\windows\ipv6-guard.ps1 -Mode rollback -RunDir "' + $RunDir + '"') -ForegroundColor Yellow
}
exit 0
