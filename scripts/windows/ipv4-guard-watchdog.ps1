#Requires -Version 5.1
<#
.SYNOPSIS
  Independent dead-man's-switch rollback watchdog for ipv4-guard.ps1.
  Automatically rolls back deployment if commit.flag is not created within TimeoutSeconds
  or if rollback.flag appears. Once committed, exits cleanly so runtime proxy failures
  stay strictly fail-closed.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$GuardScript,

    [Parameter(Mandatory = $true)]
    [string]$RunDir,

    [string]$GroupName = 'CES IPv4 Guard',

    [string]$IPv6RuleName = 'CES-Block-Public-IPv6-Direct',

    [string]$ApplyNonce = '',

    [string]$NonceFile = '',

    [int]$TimeoutSeconds = 240
)

$ErrorActionPreference = 'SilentlyContinue'
$readyFlag     = Join-Path $RunDir 'watchdog-ready.flag'
$commitFlag    = Join-Path $RunDir 'commit.flag'
$committedFlag = Join-Path $RunDir 'watchdog-committed.flag'
$rollbackFlag  = Join-Path $RunDir 'rollback.flag'
$rolledJson    = Join-Path $RunDir 'rolled-back.json'

function Test-NonceStillActive {
    if (-not $ApplyNonce -or -not $NonceFile) { return $true }
    if (-not (Test-Path -LiteralPath $NonceFile)) { return $false }
    $cur = (Get-Content -LiteralPath $NonceFile -Raw -ErrorAction SilentlyContinue)
    return ($null -ne $cur -and $cur.Trim() -eq $ApplyNonce)
}

Set-Content -LiteralPath $readyFlag -Value ([string]$PID) -Encoding ASCII
$deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)

while ([DateTime]::UtcNow -lt $deadline) {
    if (Test-Path -LiteralPath $commitFlag) {
        Set-Content -LiteralPath $committedFlag -Value ([DateTime]::UtcNow.ToString('o')) -Encoding ASCII
        exit 0
    }
    if ((Test-Path -LiteralPath $rollbackFlag) -or (Test-Path -LiteralPath $rolledJson)) {
        exit 0
    }
    if (-not (Test-NonceStillActive)) {
        exit 0
    }
    Start-Sleep -Seconds 1
}

if ((-not (Test-Path -LiteralPath $commitFlag)) -and (-not (Test-Path -LiteralPath $rollbackFlag)) -and (-not (Test-Path -LiteralPath $rolledJson)) -and (Test-NonceStillActive)) {
    & $GuardScript -Mode rollback -RunDir $RunDir -GroupName $GroupName -IPv6RuleName $IPv6RuleName -SkipIPv6Prerequisite
}
exit 0
