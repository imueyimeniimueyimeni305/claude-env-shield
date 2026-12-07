#Requires -Version 5.1
<#
.SYNOPSIS
  Independent dead-man's-switch rollback watchdog for ipv6-guard.ps1.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$RuleName,

    [Parameter(Mandatory = $true)]
    [string]$CommitPath,

    [Parameter(Mandatory = $true)]
    [string]$RolledPath,

    [string]$ApplyNonce = '',

    [string]$NonceFile = '',

    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'SilentlyContinue'

function Test-NonceStillActive {
    if (-not $ApplyNonce -or -not $NonceFile) { return $true }
    if (-not (Test-Path -LiteralPath $NonceFile)) { return $false }
    $cur = (Get-Content -LiteralPath $NonceFile -Raw -ErrorAction SilentlyContinue)
    return ($null -ne $cur -and $cur.Trim() -eq $ApplyNonce)
}

$deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)

while ([DateTime]::UtcNow -lt $deadline) {
    if (Test-Path -LiteralPath $CommitPath) {
        exit 0
    }
    if (Test-Path -LiteralPath $RolledPath) {
        exit 0
    }
    if (-not (Test-NonceStillActive)) {
        exit 0
    }
    Start-Sleep -Seconds 2
}

if ((-not (Test-Path -LiteralPath $CommitPath)) -and (-not (Test-Path -LiteralPath $RolledPath)) -and (Test-NonceStillActive)) {
    Get-NetFirewallRule -Name $RuleName -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-ULA' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-DNS-UDP' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -Name 'CES-Block-Local-IPv6-DNS-TCP' -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Set-Content -LiteralPath $RolledPath -Value ('watchdog-timeout-' + [DateTime]::UtcNow.ToString('o')) -Encoding ASCII
}
exit 0
