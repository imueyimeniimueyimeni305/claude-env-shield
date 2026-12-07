#Requires -Version 5.1
<#
.SYNOPSIS
  Transactional fail-closed public IPv6 direct-egress blocker for Windows.

.DESCRIPTION
  Exports the pre-change Windows Firewall policy (.wfw), launches an independent
  rollback watchdog, blocks direct public IPv6 outbound traffic (global unicast
  + NAT64 prefixes) while keeping ::1 loopback and link-local intact, verifies
  that direct IPv6 fails while the local proxy still succeeds, and waits for an
  external commit flag (or auto-rolls back).
#>
[CmdletBinding()]
param(
    [ValidateSet('apply', 'status', 'commit', 'rollback')]
    [string]$Mode = 'status',

    [Parameter(Mandatory = $true)]
    [string]$RunDir,

    [string]$RuleName = 'CES-Block-Public-IPv6-Direct',

    [string]$ProxyUrl = 'http://127.0.0.1:7898',

    [int]$WatchdogSeconds = 180,

    [switch]$DisableTeredo,

    [switch]$ForceReapply
)

$ErrorActionPreference = 'Stop'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges are required for this operation.'
    }
}

function Save-Json([object]$Value, [string]$Path) {
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $json = ConvertTo-Json -InputObject $Value -Depth 10
    [IO.File]::WriteAllText($Path, $json, [Text.UTF8Encoding]::new($false))
}

$run = [IO.Path]::GetFullPath($RunDir)
if (-not (Test-Path -LiteralPath $run)) {
    New-Item -ItemType Directory -Path $run -Force | Out-Null
}

$backupPath   = Join-Path $run 'ipv6-firewall-before.wfw'
$commitPath   = Join-Path $run 'ipv6-commit.flag'
$rolledPath   = Join-Path $run 'ipv6-rolledback.flag'
$resultPath   = Join-Path $run 'ipv6-result.json'
$watchdogPath = Join-Path $PSScriptRoot 'ipv6-guard-watchdog.ps1'

if ($Mode -eq 'status') {
    $activeRule = Get-NetFirewallRule -Name $RuleName -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    $persistRule = Get-NetFirewallRule -Name $RuleName -PolicyStore PersistentStore -ErrorAction SilentlyContinue
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
    $pubV6Conns = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object {
        $_.RemoteAddress -match '^[23][0-9a-fA-F]{0,3}:'
    })
    $statusObj = [pscustomobject]@{
        rule_name                    = $RuleName
        active_store_enabled         = [bool]($activeRule -and $activeRule.Enabled -eq 'True' -and $activeRule.Action -eq 'Block')
        persistent_store_enabled     = [bool]($persistRule -and $persistRule.Enabled -eq 'True' -and $persistRule.Action -eq 'Block')
        all_profiles_enabled         = (@($profiles | Where-Object { $_.Enabled -ne 'True' }).Count -eq 0)
        established_public_ipv6_tcp  = $pubV6Conns.Count
        utc                          = [DateTime]::UtcNow.ToString('o')
    }
    $statusObj | ConvertTo-Json -Depth 5
    exit 0
}

if ($Mode -eq 'commit') {
    Set-Content -LiteralPath $commitPath -Value ([DateTime]::UtcNow.ToString('o')) -Encoding ASCII
    Write-Output ('Committed IPv6 guard: ' + $commitPath)
    exit 0
}

if ($Mode -eq 'rollback') {
    Assert-Administrator
    Get-NetFirewallRule -Name $RuleName -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-ULA' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-DNS-UDP' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-DNS-TCP' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Set-Content -LiteralPath $rolledPath -Value 'manual-rollback' -Encoding ASCII
    Save-Json @{ mode = 'rollback'; rule_removed = $RuleName; utc = [DateTime]::UtcNow.ToString('o') } $resultPath
    Write-Output ('Removed IPv6 guard rules: ' + $RuleName)
    exit 0
}

# Mode -eq 'apply'
Assert-Administrator
$changed = $false
try {
    if (Get-NetFirewallRule -Name $RuleName -PolicyStore PersistentStore -ErrorAction SilentlyContinue) {
        if ($ForceReapply) {
            Get-NetFirewallRule -Name $RuleName -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-ULA' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-DNS-UDP' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-DNS-TCP' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        } else {
            throw ('Rule already exists: ' + $RuleName + '. Pass -ForceReapply to replace it idempotently.')
        }
    }

    if (-not (Test-Path -LiteralPath $backupPath)) {
        & netsh.exe advfirewall export $backupPath | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $backupPath)) {
            throw 'Firewall baseline export failed.'
        }
    }

    $rdpBefore = @(Get-NetTCPConnection -State Established -LocalPort 3389 -ErrorAction SilentlyContinue).Count

    $globalStateDir = Join-Path $env:ProgramData 'ClaudeEnvShield'
    if (-not (Test-Path -LiteralPath $globalStateDir)) {
        New-Item -ItemType Directory -Path $globalStateDir -Force | Out-Null
    }
    $v6NonceFile = Join-Path $globalStateDir 'ipv6-apply.nonce'
    $v6ApplyNonce = [guid]::NewGuid().ToString('N')
    Set-Content -LiteralPath $v6NonceFile -Value $v6ApplyNonce -Encoding ASCII

    $wdArgs = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $watchdogPath +
        '" -RuleName "' + $RuleName + '" -CommitPath "' + $commitPath +
        '" -RolledPath "' + $rolledPath + '" -ApplyNonce "' + $v6ApplyNonce +
        '" -NonceFile "' + $v6NonceFile + '" -TimeoutSeconds ' + $WatchdogSeconds
    $winPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $wdRunner = if (Test-Path -LiteralPath $winPs) { $winPs } else { (Get-Process -Id $PID).Path }
    $watchdog = Start-Process -FilePath $wdRunner `
        -ArgumentList $wdArgs -WindowStyle Hidden -PassThru
    if (-not $watchdog -or $watchdog.HasExited) {
        throw 'Rollback watchdog failed to start.'
    }

    $changed = $true
    New-NetFirewallRule `
        -Name $RuleName `
        -DisplayName $RuleName `
        -Description 'Fail-closed direct public IPv6 block (global unicast + NAT64 + legacy site-local/multicast).' `
        -Direction Outbound `
        -Action Block `
        -Enabled True `
        -Profile Any `
        -Protocol Any `
        -RemoteAddress @('2000::/3', '64:ff9b::/96', '64:ff9b:1::/48', 'fec0::/10', 'ff00::/8') `
        -PolicyStore PersistentStore | Out-Null

    # Block ALL outbound ULA (fc00::/7) traffic (closes standalone ULA DoH/443 & non-standard ports!) and link-local DNS/DoH
    $ulaRule = 'CES-Block-Local-IPv6-ULA'
    Get-NetFirewallRule -Name $ulaRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule `
        -Name $ulaRule `
        -DisplayName $ulaRule `
        -Description 'Block outbound IPv6 ULA (fc00::/7) on all ports to prevent local ULA proxy/DNS/DoH leaks.' `
        -Direction Outbound `
        -Action Block `
        -Enabled True `
        -Profile Any `
        -Protocol Any `
        -RemoteAddress @('fc00::/7') `
        -PolicyStore PersistentStore | Out-Null

    foreach ($proto in @('UDP', 'TCP')) {
        $dnsRule = 'CES-Block-Local-IPv6-DNS-' + $proto
        Get-NetFirewallRule -Name $dnsRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        New-NetFirewallRule `
            -Name $dnsRule `
            -DisplayName $dnsRule `
            -Description 'Block outbound IPv6 link-local DNS (53/853) and DoH (443) to prevent router RDNSS/DoH leaks.' `
            -Direction Outbound `
            -Action Block `
            -Enabled True `
            -Profile Any `
            -Protocol $proto `
            -RemotePort @('53', '853', '443') `
            -RemoteAddress @('fe80::/10', 'fc00::/7', 'fec0::/10') `
            -PolicyStore PersistentStore | Out-Null
    }

    Set-NetFirewallProfile -Name Domain,Private,Public -Enabled True -PolicyStore PersistentStore

    if ($DisableTeredo) {
        & netsh.exe interface teredo set state disabled | Out-Null
        & netsh.exe interface 6to4 set state disabled | Out-Null
        & netsh.exe interface isatap set state disabled | Out-Null
    }
    & ipconfig.exe /flushdns | Out-Null

    # ALWAYS verify raw literal IPv6 socket [2606:4700:4700::1111]:443 is blocked (avoids DNS AAAA false-green!)
    $tc6 = New-Object System.Net.Sockets.TcpClient([System.Net.Sockets.AddressFamily]::InterNetworkV6)
    $v6Connected = $false
    try {
        $ar6 = $tc6.BeginConnect('2606:4700:4700::1111', 443, $null, $null)
        if ($ar6.AsyncWaitHandle.WaitOne(3000, $false) -and $tc6.Connected) { $v6Connected = $true }
    } catch { } finally { $tc6.Close() }
    if ($v6Connected) {
        throw 'Direct public literal IPv6 ([2606:4700:4700::1111]:443) still succeeded after enabling block rule.'
    }
    $curlExe = Get-Command 'curl.exe' -ErrorAction SilentlyContinue

    # Verify proxy still works if ProxyUrl is provided (upgrade socks5:// -> socks5h:// to avoid local DNS leak!)
    $proxyOk = $null
    if ($ProxyUrl -and $ProxyUrl -ne 'direct') {
        $curlProxy = $ProxyUrl -replace '^socks5://', 'socks5h://'
        $probeUrls = @('https://api.ipify.org', 'https://ifconfig.me/ip', 'https://ipv4.icanhazip.com')
        $proxyOk = $false
        if ($curlExe) {
            $prevPref = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                foreach ($u in $probeUrls) {
                    $code = & curl.exe --proxy $curlProxy --silent --max-time 10 --output NUL --write-out '%{http_code}' $u 2>$null
                    if ($LASTEXITCODE -eq 0 -and $code -eq '200') {
                        $proxyOk = $true
                        break
                    }
                }
            } finally {
                $ErrorActionPreference = $prevPref
            }
        } else {
            $pyRes = & python -c "import sys; from claude_env_shield.probes import probe_http_proxy_egress; _, r = probe_http_proxy_egress(sys.argv[1]); sys.exit(0 if r.get('ok') else 1)" $ProxyUrl 2>$null
            if ($LASTEXITCODE -eq 0) { $proxyOk = $true }
        }
        if (-not $proxyOk) {
            throw 'Configured local proxy failed post-change health probe across all echo endpoints.'
        }
    }

    $rdpAfter = @(Get-NetTCPConnection -State Established -LocalPort 3389 -ErrorAction SilentlyContinue).Count
    if ($rdpBefore -gt 0 -and $rdpAfter -eq 0) {
        throw 'Existing RDP session dropped after applying IPv6 block.'
    }

    $summary = [pscustomobject]@{
        status               = 'pending_commit'
        rule_name            = $RuleName
        backup_path          = $backupPath
        commit_path          = $commitPath
        watchdog_pid         = $watchdog.Id
        watchdog_seconds     = $WatchdogSeconds
        direct_ipv6_blocked  = $true
        proxy_probe_ok       = $proxyOk
        rdp_before           = $rdpBefore
        rdp_after            = $rdpAfter
        utc                  = [DateTime]::UtcNow.ToString('o')
    }
    Save-Json $summary $resultPath
    $summary | ConvertTo-Json -Depth 5
    exit 0
} catch {
    $msg = $_.Exception.Message -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b', '[REDACTED_IP]'
    if ($changed) {
        Get-NetFirewallRule -Name $RuleName -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-DNS-UDP' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-DNS-TCP' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Set-Content -LiteralPath $rolledPath -Value 'apply-error-rollback' -Encoding ASCII
    }
    Save-Json @{ status = 'failed'; error = $msg; utc = [DateTime]::UtcNow.ToString('o') } $resultPath
    throw $msg
}
