#Requires -Version 5.1
<#
.SYNOPSIS
  Zero-manual-step Windows replication bootstrapper for claude-env-shield (v1.1.0).

.DESCRIPTION
  Replicates the full defense-in-depth protection stack onto any Windows PC in
  a single transactional flow with automatic Clash/Mihomo topology discovery:
    0) Verifies Admin privileges, checks no active Claude process is running, and
       auto-discovers your installed Clash/Mihomo client, groups, dedicated port,
       TUN adapter, and running core executable.
    1) Auto-discovers optional opt-in App-Direct presets (e.g. slack, discord, zoom,
       teams, telegram, wechat, todesk, sunlogin) & pins SHA-256 digests.
    2) Captures initial clean firewall baseline (preserved immutably across re-runs!)
       and computes exact CIDR-complement physical-NIC block plan (supporting both
       single-hop residential and chained relay topologies).
    3) Auto-hardens active Clash/Mihomo JS/YAML (pinning dedicated loopback listener)
       and hot-reloads Mihomo without restarting the core.
    4) Aligns OS timezone (explicit -TargetTimezone or auto-detected from exit IP)
       and writes official Claude Code privacy + dedicated residential proxy settings.
    5) Applies public IPv6 block + IPv4 default-outbound-block kill-switch with
       explicit management IP /32 rules & dead-man's-switch watchdogs, verifies
       ActiveStore + STUN WebRTC alignment, and commits fail-closed mode.
    6) Installs & starts the SYSTEM App-Direct learner (only if binaries pinned)
       and runs a final redacted 0-100 `ces doctor --run-probes` report.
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

    [string]$AppDirectPresets = '',

    [string[]]$ExtraAppDirectExes = @(),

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

    [switch]$SkipAppDirectDaemon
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

# Preflight: resolve PythonExe to an absolute path & verify package
$resolvedPython = (Get-Command $PythonExe -ErrorAction Stop).Source
$PythonExe = $resolvedPython
if ($PythonExe -match '\\WindowsApps\\') {
    Write-Warning ('PythonExe points to a WindowsApps store alias (' + $PythonExe + '), which NT AUTHORITY\SYSTEM cannot execute. Pass -PythonExe <full_path_to_python.exe> if installing App-Direct daemon.')
}
$verOut = & $PythonExe -m claude_env_shield --version 2>&1
if ($LASTEXITCODE -ne 0) {
    throw ('claude-env-shield is not importable from PythonExe (' + $PythonExe + '). Run `pip install -e .` first or pass -PythonExe <path>.')
}
Write-Host ('[CES] Preflight OK: ' + ($verOut | Select-Object -First 1) + ' (' + $PythonExe + ')') -ForegroundColor Green

# Step 0: Auto-discover local Clash/Mihomo topology (fresh discovery!)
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

# Avoid split-port/scheme bug: honor listener_scheme (http vs socks5) & pinned listener port consistently!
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

# Step 1: Optional opt-in App-Direct discovery & SHA-256 pinning
$policyPath = Join-Path $ProtectedDataDir 'app-direct-policy.json'
$hasPolicy = $false
if ($AppDirectPresets -or $ExtraAppDirectExes.Count -gt 0) {
    $initPolicyArgs = @('-m', 'claude_env_shield', 'app-direct', 'init', '--policy', $policyPath)
    if ($AppDirectPresets) { $initPolicyArgs += @('--presets', $AppDirectPresets) }
    foreach ($ex in $ExtraAppDirectExes) { $initPolicyArgs += @('--extra-exe', $ex) }
    Invoke-Checked $PythonExe $initPolicyArgs 'Discovering & pinning signed App-Direct binaries'
    if (Test-Path -LiteralPath $policyPath) {
        $polObj = Get-Content -LiteralPath $policyPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($polObj.trusted_binaries -and @($polObj.trusted_binaries).Count -gt 0) {
            $hasPolicy = $true
        } else {
            Write-Host '[CES] No matching App-Direct binaries found on this machine; skipping App-Direct rules & daemon.' -ForegroundColor Yellow
        }
    }
}

# Step 2: Snapshot firewall baseline (preserving immutable pre-CES initial baseline across re-runs!)
$v6Script = Join-Path $PSScriptRoot 'ipv6-guard.ps1'
$v4Script = Join-Path $PSScriptRoot 'ipv4-guard.ps1'
$allManagementIPs = @($ManagementIPs | Where-Object { $_ -and $_.Trim() })
$hasExistingV4 = [bool](Get-NetFirewallRule -PolicyStore PersistentStore -Group 'CES IPv4 Guard' -ErrorAction SilentlyContinue)
$immutableBaselineDir = Join-Path $ProtectedDataDir 'initial-baseline'

if (-not $SkipFirewall) {
    $invParams = @{
        Mode              = 'inventory'
        RunDir            = $RunDir
        CoreProcessName   = $CoreProcessName
        TunInterfaceAlias = $TunInterfaceAlias
    }
    if ($IncludeRdpManagement) { $invParams.IncludeRdpManagement = $true }
    if ($ManagementProcessNames.Count -gt 0) { $invParams.ManagementProcessNames = $ManagementProcessNames }
    & $v4Script @invParams
    if ($LASTEXITCODE -ne 0) { throw 'IPv4 guard inventory failed.' }

    # Preserve initial pre-CES firewall baseline on first run, and reuse it on re-runs so rollback never restores an already-blocked state!
    if (-not $hasExistingV4 -and -not (Test-Path -LiteralPath (Join-Path $immutableBaselineDir 'profiles.clixml'))) {
        New-Item -ItemType Directory -Path $immutableBaselineDir -Force | Out-Null
        foreach ($bf in @('baseline.wfw', 'profiles.clixml', 'outbound-allow.clixml', 'hyperv.clixml')) {
            $srcBf = Join-Path $RunDir $bf
            if (Test-Path -LiteralPath $srcBf) { Copy-Item -LiteralPath $srcBf -Destination (Join-Path $immutableBaselineDir $bf) -Force }
        }
    } elseif ($hasExistingV4 -and (Test-Path -LiteralPath (Join-Path $immutableBaselineDir 'profiles.clixml'))) {
        Write-Host '[CES] Re-run detected: reusing preserved pre-CES initial firewall baseline for safe rollback.' -ForegroundColor Yellow
        foreach ($bf in @('baseline.wfw', 'profiles.clixml', 'outbound-allow.clixml', 'hyperv.clixml')) {
            $srcBf = Join-Path $immutableBaselineDir $bf
            if (Test-Path -LiteralPath $srcBf) { Copy-Item -LiteralPath $srcBf -Destination (Join-Path $RunDir $bf) -Force }
        }
    } elseif ($hasExistingV4) {
        Write-Warning 'Existing CES IPv4 Guard rules found without an immutable initial-baseline snapshot; rollback will use current baseline only.'
    }

    $discoveredMgmtFile = Join-Path $RunDir 'management-ips.private.json'
    if (Test-Path -LiteralPath $discoveredMgmtFile) {
        $discIps = @(Get-Content -LiteralPath $discoveredMgmtFile -Raw -Encoding UTF8 | ConvertFrom-Json)
        foreach ($dip in $discIps) {
            if ($dip -and ($allManagementIPs -notcontains [string]$dip)) {
                $allManagementIPs += [string]$dip
            }
        }
    }
}
$mgmtJsonPath = Join-Path $ProtectedDataDir 'management-ips.private.json'
[IO.File]::WriteAllText($mgmtJsonPath, (ConvertTo-Json -InputObject @($allManagementIPs) -Depth 4), [Text.UTF8Encoding]::new($false))

# Step 3: Compute exact CIDR-complement guard plan (using --single-hop cleanly when no upstream relay)
$planArgs = @(
    '-m', 'claude_env_shield', 'guard-plan',
    '--clash-yaml', $runtimeYaml,
    '--residential-group', $ResidentialGroup,
    '--out-dir', $RunDir
)
if ($isSingleHop) {
    $planArgs += '--single-hop'
} else {
    $planArgs += @('--upstream-group', $UpstreamGroup)
}
foreach ($mip in $allManagementIPs) { $planArgs += @('--management-ip', $mip) }
if ($hasPolicy) { $planArgs += @('--app-direct-policy', $policyPath) }
if ($ResolveDomainHops) { $planArgs += '--resolve-domain-hops' }
Invoke-Checked $PythonExe $planArgs 'Computing exact CIDR-complement fail-closed guard plan'

Copy-Item -LiteralPath (Join-Path $RunDir 'first-hops.private.json') -Destination (Join-Path $ProtectedDataDir 'first-hops.private.json') -Force

# Step 4: Auto-harden active Clash/Mihomo JS/YAML & hot-reload core (BEFORE privacy/probes so dedicated listener is live!)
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
Invoke-Checked $PythonExe $hardenArgs 'Auto-hardening active Clash/Mihomo JS/YAML & hot-reloading core'

# Step 5: Timezone & optional regional locale alignment + official Claude privacy/proxy settings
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
$privArgs = @('-m', 'claude_env_shield', 'privacy', 'apply')
if ($ProxyUrl -and $ProxyUrl -ne 'direct') {
    $privArgs += @('--proxy-url', $ProxyUrl)
}
Invoke-Checked $PythonExe $privArgs 'Applying Claude Code privacy & dedicated proxy settings'

# Step 6: Apply IPv6 + IPv4 fail-closed kill-switches with watchdogs (fully idempotent on re-run!)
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
    }
    if ($allManagementIPs.Count -gt 0) { $applyParams.ManagementIPs = $allManagementIPs }
    if ($hasExistingV4) { $applyParams.ForceReapply = $true }
    if ($LockdownHyperV) { $applyParams.LockdownHyperV = $true }
    if ($DisableVMwareBridge) { $applyParams.DisableVMwareBridge = $true }
    if ($AllowPrivateLan) { $applyParams.AllowPrivateLan = $true }
    & $v4Script @applyParams
    if ($LASTEXITCODE -ne 0) { throw 'IPv4 guard apply failed (watchdog rolling back).' }

    & $v4Script -Mode verify -RunDir $RunDir -TunInterfaceAlias $TunInterfaceAlias
    if ($LASTEXITCODE -ne 0) {
        & $v4Script -Mode rollback -RunDir $RunDir -SkipIPv6Prerequisite
        throw 'IPv4 guard verification failed; rolled back safely.'
    }

    Invoke-Checked $PythonExe @('-m', 'claude_env_shield', 'probe', '--proxy-url', $ProxyUrl) 'Verifying HTTP proxy + STUN UDP + DNS/QUIC + IPv6 block'

    & $v4Script -Mode commit -RunDir $RunDir
    if ($LASTEXITCODE -ne 0) { throw 'IPv4 guard commit failed.' }

    # Register a lightweight SYSTEM boot/logon interface-sync task so Wintun GUID/LUID drift after reboot auto-heals!
    $syncTaskName = 'CES-Sync-Firewall-Interfaces'
    $syncAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument (
        '-NoProfile -ExecutionPolicy Bypass -File "' + $v4Script + '" -Mode sync-interfaces -RunDir "' + $ProtectedDataDir + '" -TunInterfaceAlias "' + $TunInterfaceAlias + '"'
    )
    $syncTriggerBoot = New-ScheduledTaskTrigger -AtStartup
    $syncTriggerBoot.Delay = 'PT30S'
    $syncTriggerLogon = New-ScheduledTaskTrigger -AtLogOn
    $syncTriggerLogon.Delay = 'PT15S'
    $syncPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $syncSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName $syncTaskName -Action $syncAction -Trigger @($syncTriggerBoot, $syncTriggerLogon) -Principal $syncPrincipal -Settings $syncSettings -Force | Out-Null
}

# Step 7: Install & start SYSTEM real-time App-Direct auto-learning daemon (only when binaries pinned)
if ($hasPolicy -and -not $SkipAppDirectDaemon -and -not $SkipFirewall) {
    $coreExe = $null
    $coreXml = Join-Path $RunDir 'core.clixml'
    if (Test-Path -LiteralPath $coreXml) {
        $coreExe = (Import-Clixml $coreXml).ExecutablePath
    }
    if (-not $coreExe -and $runningCore -and $runningCore.ExecutablePath) {
        $coreExe = $runningCore.ExecutablePath
    }
    if (-not $coreExe) {
        $liveCore = Find-RunningProxyCore
        if ($liveCore -and $liveCore.ExecutablePath) { $coreExe = $liveCore.ExecutablePath }
    }
    if (-not $coreExe) {
        throw 'Could not resolve proxy core executable path for App-Direct daemon.'
    }
    $daemonScript = Join-Path $PSScriptRoot 'app-direct-daemon.ps1'
    & $daemonScript -Mode install -PolicyPath $policyPath -RuntimeYaml $runtimeYaml `
        -FirstHopsFile (Join-Path $ProtectedDataDir 'first-hops.private.json') `
        -ManagementIPsFile $mgmtJsonPath `
        -CoreExePath $coreExe -TunInterfaceAlias $TunInterfaceAlias -PythonExe $PythonExe
    # Immediately reconcile any pre-existing policy endpoints cleared by ForceReapply
    & $daemonScript -Mode run-once -PolicyPath $policyPath -RuntimeYaml $runtimeYaml `
        -FirstHopsFile (Join-Path $ProtectedDataDir 'first-hops.private.json') `
        -ManagementIPsFile $mgmtJsonPath `
        -CoreExePath $coreExe -TunInterfaceAlias $TunInterfaceAlias -PythonExe $PythonExe | Out-Null
}

# Step 8: Refresh saved config with the newly pinned listener port & run final 0-100 doctor report
$finalInitArgs = @('-m', 'claude_env_shield', 'init', '--clash-dir', $ClashDir, '--residential-group', $ResidentialGroup, '--proxy-url', $ProxyUrl, '--save')
if (-not $isSingleHop -and $UpstreamGroup) { $finalInitArgs += @('--upstream-group', $UpstreamGroup) }
& $PythonExe @finalInitArgs | Out-Null
Write-Host '[CES] Running final 0-100 health check ...' -ForegroundColor Green
& $PythonExe -m claude_env_shield doctor --clash-dir $ClashDir --residential-group $ResidentialGroup --listener-port $effectiveListenerPort --run-probes --proxy-url $ProxyUrl
Write-Host ('[CES] Replication complete. Artifacts & backups saved in: ' + $RunDir) -ForegroundColor Green
if (-not $SkipFirewall) {
    Write-Host '[CES] Full rollback commands (run as Administrator if you ever need to revert):' -ForegroundColor Yellow
    Write-Host ('  .\scripts\windows\ipv4-guard.ps1 -Mode rollback -RunDir "' + $RunDir + '"') -ForegroundColor Yellow
    Write-Host ('  .\scripts\windows\ipv6-guard.ps1 -Mode rollback -RunDir "' + $RunDir + '"') -ForegroundColor Yellow
    if ($hasPolicy -and -not $SkipAppDirectDaemon) {
        Write-Host '  .\scripts\windows\app-direct-daemon.ps1 -Mode uninstall' -ForegroundColor Yellow
    }
}
exit 0
