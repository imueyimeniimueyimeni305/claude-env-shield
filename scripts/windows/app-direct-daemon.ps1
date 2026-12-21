#Requires -Version 5.1
<#
.SYNOPSIS
  Manage the Windows SYSTEM Scheduled Task for real-time signed-binary App-Direct auto-learning.

.DESCRIPTION
  Installs, removes, checks, or runs the continuous 5-second App-Direct learner
  (`ces app-direct learn --daemon --apply-firewall`). Verifies pinned binary SHA-256
  digests every cycle, reads authenticated Mihomo live connections, atomically adds
  exact /32 + port + protocol Allow rules and shrinks the physical Block rule, and
  writes ONLY redacted count/state summaries to status.json (zero raw IPs).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('install', 'uninstall', 'status', 'run-once', 'run-daemon')]
    [string]$Mode,

    [string]$TaskName = 'CES-AppDirect-AutoRefresh',

    [string]$PolicyPath = '',

    [string]$RuntimeYaml = '',

    [string]$FirstHopsFile = '',

    [string]$ManagementIPsFile = '',

    [string]$CoreExePath = '',

    [string]$TunInterfaceAlias = 'Meta',

    [string]$StatusDir = '',

    [string]$PythonExe = 'python',

    [int]$IntervalSeconds = 5
)

$ErrorActionPreference = 'Stop'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges are required.'
    }
}

function Lock-AdminOnlyAcl([string]$TargetPath, [switch]$IsDirectory) {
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

function Resolve-FirstHopArgs {
    if (-not (Test-Path -LiteralPath $FirstHopsFile)) { return @() }
    $rows = @(Get-Content -LiteralPath $FirstHopsFile -Raw -Encoding UTF8 | ConvertFrom-Json)
    $list = @()
    foreach ($r in $rows) {
        if ($r.address) {
            $list += '--first-hop'
            $list += [string]$r.address
        }
    }
    return $list
}

function Resolve-ManagementIpArgs {
    if (-not $ManagementIPsFile -or -not (Test-Path -LiteralPath $ManagementIPsFile)) { return @() }
    $rows = @(Get-Content -LiteralPath $ManagementIPsFile -Raw -Encoding UTF8 | ConvertFrom-Json)
    $list = @()
    foreach ($ip in $rows) {
        if ($ip -and ([string]$ip).Trim()) {
            $list += '--management-ip'
            $list += ([string]$ip).Trim()
        }
    }
    return $list
}

$dataRoot = Join-Path $env:ProgramData 'ClaudeEnvShield'
if (-not $PolicyPath) { $PolicyPath = Join-Path $dataRoot 'app-direct-policy.json' }
if (-not $FirstHopsFile) { $FirstHopsFile = Join-Path $dataRoot 'first-hops.private.json' }
if (-not $ManagementIPsFile) { $ManagementIPsFile = Join-Path $dataRoot 'management-ips.private.json' }
if (-not $StatusDir) { $StatusDir = Join-Path $env:ProgramData 'ClaudeEnvShieldStatus' }

if (-not $RuntimeYaml) {
    $yamlCandidates = @(
        (Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml'),
        (Join-Path $env:APPDATA 'clash-verge\clash-verge.yaml'),
        (Join-Path $env:APPDATA 'clash-nyanpasu\clash-config.yaml'),
        (Join-Path $env:APPDATA 'mihomo-party\work\config.yaml'),
        (Join-Path $env:APPDATA 'com.follow\clash\config.yaml'),
        (Join-Path $env:APPDATA 'com.follow.clash\config.yaml'),
        (Join-Path $env:USERPROFILE '.config\mihomo\config.yaml')
    )
    $RuntimeYaml = ($yamlCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1)
    if (-not $RuntimeYaml) { $RuntimeYaml = $yamlCandidates[0] }
}

if (-not $CoreExePath) {
    $coreNames = @('verge-mihomo.exe', 'verge-mihomo-alpha.exe', 'mihomo.exe', 'FlClashCore.exe', 'clash-meta.exe')
    $running = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $coreNames -contains $_.Name } | Select-Object -First 1
    if ($running -and $running.ExecutablePath) {
        $CoreExePath = [string]$running.ExecutablePath
    } else {
        $fallbackExe = Join-Path $env:ProgramFiles 'Clash Verge\verge-mihomo.exe'
        if (Test-Path -LiteralPath $fallbackExe) { $CoreExePath = $fallbackExe }
    }
}

if ($Mode -eq 'status') {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $statusFile = Join-Path $StatusDir 'status.json'
    $lastStatus = if (Test-Path -LiteralPath $statusFile) { Get-Content -LiteralPath $statusFile -Raw | ConvertFrom-Json } else { $null }
    [pscustomobject]@{
        task_installed = [bool]$task
        task_state     = if ($task) { [string]$task.State } else { 'NotInstalled' }
        policy_exists  = (Test-Path -LiteralPath $PolicyPath)
        last_status    = $lastStatus
    } | ConvertTo-Json -Depth 6
    exit 0
}

if ($Mode -eq 'run-once' -or $Mode -eq 'run-daemon') {
    if (-not (Test-Path -LiteralPath $StatusDir)) {
        New-Item -ItemType Directory -Path $StatusDir -Force | Out-Null
    }
    # Best-effort self-heal of Wintun GUID/LUID & physical NIC drift before launching learning cycle
    $v4GuardPath = Join-Path $PSScriptRoot 'ipv4-guard.ps1'
    if (Test-Path -LiteralPath $v4GuardPath) {
        try {
            & $v4GuardPath -Mode sync-interfaces -RunDir $dataRoot -TunInterfaceAlias $TunInterfaceAlias 2>$null | Out-Null
        } catch { }
    }
    $statusFile = Join-Path $StatusDir 'status.json'
    $hopArgs = Resolve-FirstHopArgs
    if (-not $hopArgs.Count) {
        throw ('No first-hop addresses found in: ' + $FirstHopsFile)
    }
    $mgmtArgs = Resolve-ManagementIpArgs
    $pyArgs = @(
        '-m', 'claude_env_shield', 'app-direct', 'learn',
        '--policy', $PolicyPath,
        '--runtime-yaml', $RuntimeYaml,
        '--core-exe', $CoreExePath,
        '--tun-interface', $TunInterfaceAlias,
        '--status-file', $statusFile,
        '--apply-firewall'
    ) + $hopArgs + $mgmtArgs

    if ($Mode -eq 'run-daemon') {
        $pyArgs += @('--daemon', '--interval', [string]$IntervalSeconds)
    } else {
        $pyArgs += @('--poll-logs', '--reconcile-firewall')
    }
    & $PythonExe @pyArgs
    exit $LASTEXITCODE
}

Assert-Administrator

if ($Mode -eq 'uninstall') {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Output ('Removed scheduled task: ' + $TaskName)
    exit 0
}

if ($Mode -eq 'install') {
    if (-not (Test-Path -LiteralPath $PolicyPath)) {
        throw ('Policy file does not exist: ' + $PolicyPath)
    }
    if (-not (Test-Path -LiteralPath $FirstHopsFile)) {
        throw ('First-hops file does not exist: ' + $FirstHopsFile)
    }
    if (-not $CoreExePath -or -not (Test-Path -LiteralPath $CoreExePath)) {
        throw ('Proxy core executable not found. Start your Clash/Mihomo client or pass -CoreExePath <path>. Checked: ' + $CoreExePath)
    }
    $resolvedPy = (Get-Command $PythonExe -ErrorAction Stop).Source
    if ($resolvedPy -match '\\WindowsApps\\') {
        throw ('PythonExe (' + $resolvedPy + ') is a user-scoped WindowsApps alias inaccessible to NT AUTHORITY\SYSTEM. Pass -PythonExe <real_python_exe_path>.')
    }
    # Stage daemon & sibling ipv4-guard scripts under ACL-locked %ProgramData%\ClaudeEnvShield\scripts\
    # (never run a SYSTEM task directly from a user-writable clone directory!)
    if (-not (Test-Path -LiteralPath $dataRoot)) {
        New-Item -ItemType Directory -Path $dataRoot -Force | Out-Null
    }
    $stagedScriptsDir = Join-Path $dataRoot 'scripts'
    if (-not (Test-Path -LiteralPath $stagedScriptsDir)) {
        New-Item -ItemType Directory -Path $stagedScriptsDir -Force | Out-Null
    }
    Lock-AdminOnlyAcl -TargetPath $dataRoot -IsDirectory
    Lock-AdminOnlyAcl -TargetPath $stagedScriptsDir -IsDirectory

    $stagedDaemonScript = Join-Path $stagedScriptsDir 'app-direct-daemon.ps1'
    if ([IO.Path]::GetFullPath($PSCommandPath) -ine [IO.Path]::GetFullPath($stagedDaemonScript)) {
        Copy-Item -LiteralPath $PSCommandPath -Destination $stagedDaemonScript -Force
    }
    Lock-AdminOnlyAcl -TargetPath $stagedDaemonScript

    $srcV4 = Join-Path $PSScriptRoot 'ipv4-guard.ps1'
    if (Test-Path -LiteralPath $srcV4 -PathType Leaf) {
        $dstV4 = Join-Path $stagedScriptsDir 'ipv4-guard.ps1'
        if ([IO.Path]::GetFullPath($srcV4) -ine [IO.Path]::GetFullPath($dstV4)) {
            Copy-Item -LiteralPath $srcV4 -Destination $dstV4 -Force
        }
        Lock-AdminOnlyAcl -TargetPath $dstV4
    }

    $args = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $stagedDaemonScript +
        '" -Mode run-daemon -PolicyPath "' + $PolicyPath +
        '" -RuntimeYaml "' + $RuntimeYaml +
        '" -FirstHopsFile "' + $FirstHopsFile +
        '" -ManagementIPsFile "' + $ManagementIPsFile +
        '" -CoreExePath "' + $CoreExePath +
        '" -TunInterfaceAlias "' + $TunInterfaceAlias +
        '" -StatusDir "' + $StatusDir +
        '" -PythonExe "' + $resolvedPy +
        '" -IntervalSeconds ' + $IntervalSeconds
    $winPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $taskRunner = if (Test-Path -LiteralPath $winPs) { $winPs } else { (Get-Process -Id $PID).Path }
    $action = New-ScheduledTaskAction -Execute $taskRunner -Argument $args
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
    # Stop any running prior daemon instance BEFORE re-registering/starting so fresh startup reconciles all rules!
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 600
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Write-Output ('Installed and started real-time App-Direct scheduled task: ' + $TaskName)
    exit 0
}
