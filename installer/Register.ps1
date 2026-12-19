param([Parameter(Mandatory)][ValidateSet('Install','Remove')][string]$Action)
$ErrorActionPreference='Stop'
$taskName='SentinelForge Security Monitor'
$root=Join-Path $env:ProgramFiles 'SentinelForgeMonitor'
if ($PSScriptRoot -ne $root) { throw 'Unexpected installation path' }
$agent=Join-Path $root 'SentinelForgeAgent.exe'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if ($identity.IsSystem) { throw 'Install under intended interactive account, not SYSTEM' }
$old=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
if ($old -and ($old.Actions.Count -ne 1 -or $old.Actions[0].Execute -ne $agent)) { throw 'Existing task needs reviewed migration' }
$target=[EnvironmentVariableTarget]::Machine
$paths=@([Environment]::GetEnvironmentVariable('Path',$target) -split ';' | Where-Object { $_ -and $_ -ne $root })
if ($Action -eq 'Install') {
    if (!(Test-Path -LiteralPath $agent -PathType Leaf)) { throw 'Missing agent' }
    $principal=New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
    $trigger=New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
    $settings=New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    $taskAction=New-ScheduledTaskAction -Execute $agent
    Register-ScheduledTask -TaskName $taskName -Action $taskAction -Principal $principal -Trigger $trigger -Settings $settings -Force | Out-Null
    $paths+=$root
} elseif ($old) {
    Stop-ScheduledTask -TaskName $taskName
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
}
[Environment]::SetEnvironmentVariable('Path',($paths -join ';'),$target)
