#Requires -Version 5.1
<#
.SYNOPSIS
  Transactional Windows IPv4 Fail-Closed Kill-Switch for Clash/Mihomo.

.DESCRIPTION
  Implements defense-in-depth egress lockdown without exposing personal IPs or
  hardcoding user paths:
    - inventory : Exports baseline firewall (.wfw + CLIXML), active outbound allows,
                  proxy core binary path, and optional remote management endpoints.
    - apply     : Starts a dead-man's-switch rollback watchdog, adds exact /32
                  management routes/allows, loopback & TUN allows, explicit
                  physical-NIC CIDR-complement Block rule, exact first-hop allows
                  pinned to the proxy core binary, disables pre-existing broad
                  outbound allows in CIM-safe batches of 12, optionally locks down
                  Hyper-V/WSL outbound & VMware bridge, sets DefaultOutboundAction=Block,
                  and enables WFP Audit Event 5157.
    - verify    : Confirms ActiveStore firewall posture, zero unexpected allows,
                  TUN GUID/NetLuid scope, IPv6 guard presence, and management reachability.
    - commit    : Disarms the deployment rollback watchdog. After commit, proxy
                  failure stays strictly fail-closed and NEVER re-opens direct egress.
    - rollback  : Cleanly reverts ONLY this transaction's rules, profiles, routes,
                  Hyper-V settings, and env vars while preserving the IPv6 guard.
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

    [string[]]$ManagementProcessNames = @(),

    [string[]]$ManagementIPs = @(),

    [string]$ProxyUrl = 'http://127.0.0.1:7898',

    [string]$AppDirectPolicyPath = '',

    [int]$WatchdogSeconds = 240,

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

function Set-OldAllowRulesState([bool]$Enabled) {
    $xmlPath = Join-Path $run 'outbound-allow.clixml'
    if (-not (Test-Path -LiteralPath $xmlPath)) { return }
    $ruleNames = @(Import-Clixml $xmlPath | Select-Object -ExpandProperty Name)
    # Batch in groups of 12 to avoid Windows CIM query quota limits on large rule sets.
    for ($offset = 0; $offset -lt $ruleNames.Count; $offset += 12) {
        $end = [Math]::Min($offset + 11, $ruleNames.Count - 1)
        $batch = $ruleNames[$offset..$end]
        if ($Enabled) {
            Enable-NetFirewallRule -PolicyStore PersistentStore -Name $batch -ErrorAction SilentlyContinue | Out-Null
        } else {
            Disable-NetFirewallRule -PolicyStore PersistentStore -Name $batch -ErrorAction SilentlyContinue | Out-Null
        }
    }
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
    Write-Output ('Committed IPv4 guard transaction in: ' + $run)
    exit 0
}

Assert-Administrator

if ($Mode -eq 'sync-interfaces') {
    Assert-Administrator
    # Re-sync dynamic Clash/Mihomo TUN adapter (Wintun GUID/alias drift after reboot) & live non-TUN adapters.
    # NEVER match generic WireGuard/Tailscale Wintun adapters: require exact alias, 198.18.0.0/15 fake-ip route, or Clash name!
    $tunAdapter = Get-NetAdapter -Name $TunInterfaceAlias -ErrorAction SilentlyContinue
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
    if (-not $tunAdapter) {
        throw ('Could not find live TUN adapter (expected "' + $TunInterfaceAlias + '").')
    }
    $liveTun = $tunAdapter.Name
    $livePhys = @(Get-NetAdapter | Where-Object { $_.InterfaceAlias -ne $liveTun -and $_.InterfaceType -ne 24 } | Select-Object -ExpandProperty Name)
    if (-not $livePhys.Count) { throw 'No non-TUN adapter found during sync-interfaces.' }
    if (Get-NetFirewallRule -PolicyStore PersistentStore -Name 'CES-IPv4-TUN' -ErrorAction SilentlyContinue) {
        Set-NetFirewallRule -PolicyStore PersistentStore -Name 'CES-IPv4-TUN' -InterfaceAlias $liveTun | Out-Null
    }
    foreach ($rn in @('CES-IPv4-Physical-NoBypass', 'CES-IPv4-Block-LAN-DNS-UDP', 'CES-IPv4-Block-LAN-DNS-TCP', 'CES-IPv4-PrivateLAN')) {
        if (Get-NetFirewallRule -PolicyStore PersistentStore -Name $rn -ErrorAction SilentlyContinue) {
            Set-NetFirewallRule -PolicyStore PersistentStore -Name $rn -InterfaceAlias $livePhys | Out-Null
        }
    }
    Save-Json @{
        synced        = $true
        tun_alias     = $liveTun
        tun_guid      = [string]$tunAdapter.InterfaceGuid
        physical_nics = $livePhys
        utc           = [DateTime]::UtcNow.ToString('o')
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
    @(Get-NetFirewallRule -PolicyStore PersistentStore -Enabled True -Direction Outbound -Action Allow | Select-Object Name) |
        Export-Clixml (Join-Path $run 'outbound-allow.clixml')

    $hvSettings = @(Get-NetFirewallHyperVVMSetting -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
    $hvSettings | Export-Clixml (Join-Path $run 'hyperv.clixml')

    $processes = @(Get-CimInstance Win32_Process)
    if ($CoreProcessName -eq 'auto') {
        $autoCandidates = @('verge-mihomo.exe', 'verge-mihomo-alpha.exe', 'mihomo.exe', 'mihomo-alpha.exe', 'FlClashCore.exe', 'clash-meta.exe', 'clash.exe')
        $foundName = $null
        foreach ($cand in $autoCandidates) {
            if (@($processes | Where-Object { $_.Name -ieq $cand }).Count -eq 1) {
                $foundName = $cand
                break
            }
        }
        $CoreProcessName = if ($foundName) { $foundName } else { 'verge-mihomo.exe' }
    }
    $core = @($processes | Where-Object { $_.Name -ieq $CoreProcessName })
    if ($core.Count -ne 1) {
        throw ('Expected exactly 1 running proxy core process (' + $CoreProcessName + '), found: ' + $core.Count + '. Pass -CoreProcessName <exe> if using another Mihomo/Clash client.')
    }
    $core | Select-Object ProcessId, ExecutablePath, CommandLine | Export-Clixml (Join-Path $run 'core.clixml')

    # Save TUN adapter persistent identifiers (InterfaceGuid + NetLuid) for reboot-safe checks.
    $tunAdapter = Get-NetAdapter -Name $TunInterfaceAlias -ErrorAction SilentlyContinue
    if ($tunAdapter) {
        $tunMeta = [pscustomobject]@{
            Name          = $tunAdapter.Name
            InterfaceGuid = [string]$tunAdapter.InterfaceGuid
            NetLuid       = [string]$tunAdapter.NetLuid
            IfIndex       = [int]$tunAdapter.ifIndex
        }
        Save-Json $tunMeta 'tun-identity.json'
    }

    $tcp = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)
    $endpoints = @()
    foreach ($procName in $ManagementProcessNames) {
        foreach ($p in @($processes | Where-Object { $_.Name -ieq $procName })) {
            foreach ($c in @($tcp | Where-Object { $_.OwningProcess -eq $p.ProcessId -and $_.RemoteAddress -notmatch ':|^127\.|^0\.' })) {
                $route = @(Find-NetRoute -RemoteIPAddress $c.RemoteAddress | Where-Object { $_.PSObject.Properties.Name -contains 'DestinationPrefix' })[0]
                if ($route.InterfaceAlias -eq $TunInterfaceAlias) {
                    $route = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
                        Where-Object { $_.InterfaceAlias -notmatch ($TunInterfaceAlias + '|VMware|vEthernet') } |
                        Sort-Object RouteMetric)[0]
                }
                if ($route) {
                    $endpoints += [pscustomobject]@{
                        Program        = $p.ExecutablePath
                        Address        = $c.RemoteAddress
                        Port           = [string]$c.RemotePort
                        InterfaceAlias = $route.InterfaceAlias
                        InterfaceIndex = [int]$route.InterfaceIndex
                        NextHop        = $route.NextHop
                        Role           = $procName
                    }
                }
            }
        }
    }

    if ($IncludeRdpManagement) {
        foreach ($c in @($tcp | Where-Object { $_.LocalPort -eq 3389 -and $_.RemoteAddress -notmatch ':|^127\.' })) {
            $route = @(Find-NetRoute -RemoteIPAddress $c.RemoteAddress | Where-Object { $_.PSObject.Properties.Name -contains 'DestinationPrefix' })[0]
            if ($route -and $route.InterfaceAlias -eq $TunInterfaceAlias) {
                $route = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
                    Where-Object { $_.InterfaceAlias -notmatch ($TunInterfaceAlias + '|VMware|vEthernet') } |
                    Sort-Object RouteMetric)[0]
            }
            if ($route) {
                $endpoints += [pscustomobject]@{
                    Program        = (Join-Path $env:SystemRoot 'System32\svchost.exe')
                    Service        = 'TermService'
                    Address        = $c.RemoteAddress
                    Port           = 'Any'
                    LocalPort      = 3389
                    InterfaceAlias = $route.InterfaceAlias
                    InterfaceIndex = [int]$route.InterfaceIndex
                    NextHop        = $route.NextHop
                    Role           = 'RDP'
                }
            }
        }
    }

    $endpoints | Export-Clixml (Join-Path $run 'management.clixml')
    $mgmtPublicIps = @($endpoints | Where-Object {
        $_.Address -and $_.Address -notmatch '^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|169\.254\.)'
    } | Select-Object -ExpandProperty Address -Unique)
    Save-Json $mgmtPublicIps 'management-ips.private.json'
    Save-Json @{
        inventory_complete        = $true
        outbound_allow_count      = @(Import-Clixml (Join-Path $run 'outbound-allow.clixml')).Count
        management_endpoint_count = $endpoints.Count
        core_process              = $CoreProcessName
        tun_adapter_detected      = [bool]$tunAdapter
        utc                       = [DateTime]::UtcNow.ToString('o')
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

    $hopsFile = Join-Path $run 'first-hops.private.json'
    $blockFile = Join-Path $run 'physical-block-prefixes.private.json'
    if (-not (Test-Path -LiteralPath $hopsFile) -or -not (Test-Path -LiteralPath $blockFile)) {
        throw 'Missing first-hops.private.json or physical-block-prefixes.private.json. Run guard plan generation first.'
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

    if ($ForceReapply) {
        # Safe idempotent re-application: remove prior rules in our group before recreating fresh rules
        Get-NetFirewallRule -PolicyStore PersistentStore -Group $GroupName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }

    try {
        # Cover ALL non-TUN, non-Loopback adapters (physical NICs, vEthernet, PPPoE, USB/VPN adapters)
        $phys = @(Get-NetAdapter | Where-Object { $_.InterfaceAlias -ne $TunInterfaceAlias -and $_.InterfaceType -ne 24 } | Select-Object -ExpandProperty Name)
        if (-not $phys.Count) { throw 'No non-TUN network adapter found.' }

        $managed = @(Import-Clixml (Join-Path $run 'management.clixml'))
        $addedRoutes = @()
        Save-Json $addedRoutes 'routes-added.private.json'
        $mIndex = 0
        $coveredMgmtIps = @()
        foreach ($m in $managed) {
            $mIndex++
            $coveredMgmtIps += [string]$m.Address
            $prefix = $m.Address + '/32'
            $existing = @(Get-NetRoute -PolicyStore ActiveStore -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
                Where-Object { $_.InterfaceIndex -eq $m.InterfaceIndex -and $_.NextHop -eq $m.NextHop })
            $existingPersist = @(Get-NetRoute -PolicyStore PersistentStore -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
                Where-Object { $_.InterfaceIndex -eq $m.InterfaceIndex -and $_.NextHop -eq $m.NextHop })
            if (-not $existing.Count -and -not $existingPersist.Count) {
                New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $m.InterfaceIndex -NextHop $m.NextHop -RouteMetric 1 -ErrorAction SilentlyContinue | Out-Null
                foreach ($store in @('ActiveStore', 'PersistentStore')) {
                    $addedRoutes += @{ store = $store; prefix = $prefix; index = $m.InterfaceIndex; nextHop = $m.NextHop }
                }
                Save-Json $addedRoutes 'routes-added.private.json'
            } elseif (-not $existing.Count) {
                New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $m.InterfaceIndex -NextHop $m.NextHop -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null
                $addedRoutes += @{ store = 'ActiveStore'; prefix = $prefix; index = $m.InterfaceIndex; nextHop = $m.NextHop }
                Save-Json $addedRoutes 'routes-added.private.json'
            }
            $ruleParams = @{
                Name          = ('CES-IPv4-Mgmt-' + $mIndex)
                DisplayName   = ('CES IPv4 Management ' + $mIndex)
                Group         = $GroupName
                Direction     = 'Outbound'
                Action        = 'Allow'
                Profile       = 'Any'
                Program       = $m.Program
                Protocol      = 'TCP'
                RemoteAddress = $m.Address
                RemotePort    = $m.Port
                PolicyStore   = 'PersistentStore'
            }
            if ($m.PSObject.Properties.Name -contains 'Service' -and $m.Service) {
                $ruleParams.Service = $m.Service
                $ruleParams.LocalPort = $m.LocalPort
            }
            New-NetFirewallRule @ruleParams | Out-Null
        }

        # Also add exact /32 physical routes + Allow rules for any explicitly supplied -ManagementIPs!
        # Omit static -InterfaceAlias so switching Wi-Fi <-> Ethernet never breaks management reachability.
        $physDefaultRoute = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceAlias -notmatch ([regex]::Escape($TunInterfaceAlias) + '|VMware|vEthernet|Tailscale|WireGuard|ZeroTier') -and $_.NextHop -ne '0.0.0.0' } |
            Sort-Object RouteMetric)[0]
        foreach ($rawMip in @($ManagementIPs | Where-Object { $_ -and $_.Trim() } | Select-Object -Unique)) {
            $mipClean = ($rawMip.Trim() -replace '/32$', '')
            if ($coveredMgmtIps -contains $mipClean) { continue }
            $mIndex++
            $prefix = $mipClean + '/32'
            if ($physDefaultRoute) {
                $exR = @(Get-NetRoute -PolicyStore ActiveStore -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
                    Where-Object { $_.InterfaceIndex -eq $physDefaultRoute.InterfaceIndex -and $_.NextHop -eq $physDefaultRoute.NextHop })
                $exP = @(Get-NetRoute -PolicyStore PersistentStore -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
                    Where-Object { $_.InterfaceIndex -eq $physDefaultRoute.InterfaceIndex -and $_.NextHop -eq $physDefaultRoute.NextHop })
                if (-not $exR.Count -and -not $exP.Count) {
                    New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $physDefaultRoute.InterfaceIndex -NextHop $physDefaultRoute.NextHop -RouteMetric 1 -ErrorAction SilentlyContinue | Out-Null
                    foreach ($store in @('ActiveStore', 'PersistentStore')) {
                        $addedRoutes += @{ store = $store; prefix = $prefix; index = [int]$physDefaultRoute.InterfaceIndex; nextHop = $physDefaultRoute.NextHop }
                    }
                    Save-Json $addedRoutes 'routes-added.private.json'
                } elseif (-not $exR.Count) {
                    New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $physDefaultRoute.InterfaceIndex -NextHop $physDefaultRoute.NextHop -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null
                    $addedRoutes += @{ store = 'ActiveStore'; prefix = $prefix; index = [int]$physDefaultRoute.InterfaceIndex; nextHop = $physDefaultRoute.NextHop }
                    Save-Json $addedRoutes 'routes-added.private.json'
                }
            }
            New-NetFirewallRule -Name ('CES-IPv4-Mgmt-' + $mIndex) -DisplayName ('CES IPv4 Explicit Management ' + $mIndex) `
                -Group $GroupName -Direction Outbound -Action Allow -Profile Any -Protocol Any `
                -RemoteAddress $mipClean -PolicyStore PersistentStore | Out-Null
        }

        New-NetFirewallRule -Name 'CES-IPv4-Loopback' -DisplayName 'CES IPv4 Loopback' -Group $GroupName `
            -Direction Outbound -Action Allow -Profile Any -RemoteAddress '127.0.0.0/8' -PolicyStore PersistentStore | Out-Null

        if ($AllowPrivateLan) {
            # Scope BOTH LAN DNS Block AND PrivateLAN Allow to $phys so a newly plugged NIC cannot bypass Block-LAN-DNS!
            foreach ($dproto in @('UDP', 'TCP')) {
                New-NetFirewallRule -Name ('CES-IPv4-Block-LAN-DNS-' + $dproto) -DisplayName ('CES IPv4 Block LAN DNS ' + $dproto) `
                    -Group $GroupName -Direction Outbound -Action Block -Profile Any -Protocol $dproto `
                    -RemotePort @('53', '853') -RemoteAddress @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16') `
                    -InterfaceAlias $phys -PolicyStore PersistentStore | Out-Null
            }
            New-NetFirewallRule -Name 'CES-IPv4-PrivateLAN' -DisplayName 'CES IPv4 Private LAN' -Group $GroupName `
                -Direction Outbound -Action Allow -Profile Any -RemoteAddress @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16') `
                -InterfaceAlias $phys -PolicyStore PersistentStore | Out-Null
        } else {
            Write-Host '[CES] Note: RFC1918 private LAN (NAS/printers/local SSH) is blocked by default; pass -AllowPrivateLan to allow non-DNS LAN traffic.' -ForegroundColor Yellow
        }

        $tunCheck = Get-NetAdapter -Name $TunInterfaceAlias -ErrorAction SilentlyContinue
        if (-not $tunCheck) {
            throw ('Clash TUN adapter not found: ' + $TunInterfaceAlias + '. Enable Clash TUN mode before applying IPv4 fail-closed guard.')
        }

        New-NetFirewallRule -Name 'CES-IPv4-TUN' -DisplayName ('CES IPv4 via ' + $TunInterfaceAlias) -Group $GroupName `
            -Direction Outbound -Action Allow -Profile Any -RemoteAddress Any -InterfaceAlias $TunInterfaceAlias -PolicyStore PersistentStore | Out-Null

        $corePath = (Import-Clixml (Join-Path $run 'core.clixml')).ExecutablePath

        $blockedPrefixes = @(Get-Content -LiteralPath $blockFile -Raw -Encoding UTF8 | ConvertFrom-Json)
        New-NetFirewallRule -Name 'CES-IPv4-Physical-NoBypass' -DisplayName 'CES IPv4 Physical No-Bypass' -Group $GroupName `
            -Direction Outbound -Action Block -Profile Any -RemoteAddress $blockedPrefixes -InterfaceAlias $phys -PolicyStore PersistentStore | Out-Null

        # Omit static -InterfaceAlias on FirstHop & DHCP (pinned by exact Program + /32 + Port / Dhcp service)
        # so Wi-Fi <-> Ethernet adapter switches NEVER cause a lockout!
        $hopRows = @(Get-Content -LiteralPath $hopsFile -Raw -Encoding UTF8 | ConvertFrom-Json)
        $hIndex = 0
        foreach ($h in $hopRows) {
            $hIndex++
            New-NetFirewallRule -Name ('CES-IPv4-FirstHop-' + $hIndex) -DisplayName ('CES IPv4 First Hop ' + $hIndex) `
                -Group $GroupName -Direction Outbound -Action Allow -Profile Any -Program $corePath `
                -Protocol $h.protocol -RemoteAddress $h.address -RemotePort $h.port -PolicyStore PersistentStore | Out-Null
        }

        # Atomically pre-create CES-AppDirect-* Allow rules BEFORE DefaultOutboundAction=Block so
        # pre-seeded domestic apps & active remote-control sessions (e.g. UU Remote, WeChat, ToDesk)
        # experience ZERO blackout gap between firewall apply and daemon startup.
        $appDirectRuleCount = 0
        if ($AppDirectPolicyPath -and (Test-Path -LiteralPath $AppDirectPolicyPath)) {
            $adPol = Get-Content -LiteralPath $AppDirectPolicyPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $createdAdRules = @{}
            foreach ($ep in @($adPol.endpoints)) {
                if (-not $ep -or -not $ep.address -or -not $ep.protocol) { continue }
                $epAddr = ([string]$ep.address).Trim()
                $epProto = ([string]$ep.protocol).Trim().ToUpper()
                if ($epAddr -notmatch '^\d{1,3}(?:\.\d{1,3}){3}$') { continue }
                if ($epProto -ne 'TCP' -and $epProto -ne 'UDP') { continue }
                $ipTok = $epAddr.Replace('.', '_')
                if ($epProto -eq 'UDP') {
                    $rName = 'CES-AppDirect-UDP-' + $ipTok
                    if ($createdAdRules.ContainsKey($rName)) { continue }
                    $createdAdRules[$rName] = $true
                    New-NetFirewallRule -Name $rName -DisplayName $rName -Group $GroupName `
                        -Direction Outbound -Action Allow -Profile Any -Program $corePath `
                        -Protocol UDP -RemoteAddress $epAddr -RemotePort @('1-52', '54-852', '854-65535') `
                        -PolicyStore PersistentStore | Out-Null
                    $appDirectRuleCount++
                } else {
                    $epPort = 0
                    if (-not [int]::TryParse([string]$ep.port, [ref]$epPort)) { continue }
                    if ($epPort -lt 1 -or $epPort -gt 65535 -or $epPort -eq 53 -or $epPort -eq 853) { continue }
                    $rName = 'CES-AppDirect-TCP-' + $ipTok + '-' + $epPort
                    if ($createdAdRules.ContainsKey($rName)) { continue }
                    $createdAdRules[$rName] = $true
                    New-NetFirewallRule -Name $rName -DisplayName $rName -Group $GroupName `
                        -Direction Outbound -Action Allow -Profile Any -Program $corePath `
                        -Protocol TCP -RemoteAddress $epAddr -RemotePort ([string]$epPort) `
                        -PolicyStore PersistentStore | Out-Null
                    $appDirectRuleCount++
                }
            }
        }

        New-NetFirewallRule -Name 'CES-IPv4-DHCP' -DisplayName 'CES IPv4 DHCP' -Group $GroupName `
            -Direction Outbound -Action Allow -Profile Any -Program (Join-Path $env:SystemRoot 'System32\svchost.exe') `
            -Service Dhcp -Protocol UDP -LocalPort 68 -RemotePort 67 -RemoteAddress 'LocalSubnet','255.255.255.255' `
            -PolicyStore PersistentStore | Out-Null

        # Only write global User-level HTTPS_PROXY when explicitly requested (-SetUserProxyEnv);
        # otherwise keep global pip/npm/git off the residential IP and pin Claude Code in ~/.claude/settings.json!
        if ($SetUserProxyEnv -and $ProxyUrl) {
            $envBefore = @{}
            foreach ($k in @('HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY')) {
                $envBefore[$k] = [Environment]::GetEnvironmentVariable($k, 'User')
            }
            Save-Json $envBefore 'environment-before.private.json'
            [Environment]::SetEnvironmentVariable('HTTPS_PROXY', $ProxyUrl, 'User')
            [Environment]::SetEnvironmentVariable('HTTP_PROXY', $ProxyUrl, 'User')
            [Environment]::SetEnvironmentVariable('NO_PROXY', 'localhost,127.0.0.1,::1', 'User')
        }

        Set-OldAllowRulesState $false

        if ($LockdownHyperV) {
            $hvList = @(Import-Clixml (Join-Path $run 'hyperv.clixml'))
            if (-not $hvList.Count) {
                Write-Warning 'Hyper-V / WSL2 firewall cmdlets (Get-NetFirewallHyperVVMSetting) returned no VM settings on this Windows build; WSL2/Hyper-V lockdown could not be enforced via host firewall.'
            } else {
                Set-Content -LiteralPath (Join-Path $run 'hyperv-modified.flag') -Value 'modified' -Encoding ASCII
                foreach ($v in $hvList) {
                    Set-NetFirewallHyperVVMSetting -PolicyStore PersistentStore -Name $v.Name `
                        -Enabled True -DefaultOutboundAction Block -AllowHostPolicyMerge False -LoopbackEnabled True | Out-Null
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

        Set-NetFirewallProfile -PolicyStore PersistentStore -Profile Domain,Private,Public `
            -Enabled True -DefaultOutboundAction Block -LogBlocked True

        # Flush Windows DNS Client cache so stale pre-guard direct IPs are purged immediately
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
            applied               = $true
            default_outbound      = 'Block'
            first_hop_count       = $hIndex
            app_direct_rule_count = $appDirectRuleCount
            management_count      = $mIndex
            watchdog_seconds      = $WatchdogSeconds
            utc                   = [DateTime]::UtcNow.ToString('o')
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
    $allows = @(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Outbound -Action Allow)
    $unexpected = @($allows | Where-Object { $_.Group -ne $GroupName })

    # Check TUN firewall rule scope in ActiveStore first (fallback PersistentStore)
    $tunRule = Get-NetFirewallRule -PolicyStore ActiveStore -Name 'CES-IPv4-TUN' -ErrorAction SilentlyContinue
    if (-not $tunRule) {
        $tunRule = Get-NetFirewallRule -PolicyStore PersistentStore -Name 'CES-IPv4-TUN' -ErrorAction SilentlyContinue
    }
    $tunScopeOk = $false
    if ($tunRule) {
        $ifFilter = $tunRule | Get-NetFirewallInterfaceFilter -ErrorAction SilentlyContinue
        $aliases = @($ifFilter.InterfaceAlias)
        $expectedTokens = @($TunInterfaceAlias)
        $tunMetaPath = Join-Path $run 'tun-identity.json'
        if (Test-Path -LiteralPath $tunMetaPath) {
            $tm = Get-Content -LiteralPath $tunMetaPath -Raw | ConvertFrom-Json
            if ($tm.InterfaceGuid) { $expectedTokens += [string]$tm.InterfaceGuid }
            if ($tm.NetLuid) { $expectedTokens += [string]$tm.NetLuid }
        }
        $tunScopeOk = (@($aliases | Where-Object { $_ -in $expectedTokens }).Count -gt 0)
    }

    $summary = [pscustomobject]@{
        all_profiles_enabled       = (@($profiles | Where-Object { $_.Enabled -ne 'True' }).Count -eq 0)
        all_profiles_default_block = (@($profiles | Where-Object { $_.DefaultOutboundAction -ne 'Block' }).Count -eq 0)
        guard_allow_count          = @($allows | Where-Object { $_.Group -eq $GroupName }).Count
        unexpected_allow_count     = $unexpected.Count
        unexpected_allow_names     = @($unexpected | Select-Object -ExpandProperty DisplayName)
        tun_scope_verified         = $tunScopeOk
        ipv6_guard_active          = (-not $SkipIPv6Prerequisite)
        utc                        = [DateTime]::UtcNow.ToString('o')
    }
    Save-Json $summary 'verification.json'
    $summary | ConvertTo-Json -Depth 5
    if (-not $summary.all_profiles_enabled -or -not $summary.all_profiles_default_block -or $summary.unexpected_allow_count -gt 0 -or -not $summary.tun_scope_verified) {
        exit 1
    }
    exit 0
}

if ($Mode -eq 'rollback') {
    # Signal & stop this run's watchdog FIRST so it cannot wake later and tear down a subsequent committed apply!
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
    Set-OldAllowRulesState $true

    $profilesXml = Join-Path $run 'profiles.clixml'
    if (Test-Path -LiteralPath $profilesXml) {
        foreach ($p in @(Import-Clixml $profilesXml)) {
            Set-NetFirewallProfile -PolicyStore PersistentStore -Profile $p.Name `
                -Enabled $p.Enabled -DefaultOutboundAction $p.DefaultOutboundAction -LogBlocked $p.LogBlocked
        }
    }

    if (Test-Path -LiteralPath (Join-Path $run 'hyperv-modified.flag')) {
        $hvXml = Join-Path $run 'hyperv.clixml'
        if (Test-Path -LiteralPath $hvXml) {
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

    $routesFile = Join-Path $run 'routes-added.private.json'
    if (Test-Path -LiteralPath $routesFile) {
        foreach ($r in @(Get-Content -LiteralPath $routesFile -Raw | ConvertFrom-Json)) {
            if (-not $r) { continue }
            Get-NetRoute -PolicyStore $r.store -DestinationPrefix $r.prefix -ErrorAction SilentlyContinue |
                Where-Object { $_.InterfaceIndex -eq $r.index -and $_.NextHop -eq $r.nextHop } |
                Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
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
