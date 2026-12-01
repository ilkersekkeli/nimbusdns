<#
.SYNOPSIS
    Stops and removes the NimbusDNS client query collector.

.DESCRIPTION
    Removes the scheduled task and the program folder. By default the data
    folder (config, key, bookmark, log) and the Analytical log setting are
    kept, so a reinstall continues where it stopped.

    -DisableAnalyticalLog  also turns the DNS Analytical log off.
    -RemoveData            also deletes the data folder (key and bookmark).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'NimbusDnsCollector'),
    [string]$DataDir = (Join-Path $env:ProgramData 'NimbusDnsCollector'),
    [string]$TaskName = 'NimbusDNS Client Query Collector',
    [switch]$DisableAnalyticalLog,
    [switch]$RemoveData
)

$ErrorActionPreference = 'Stop'
$logName = 'Microsoft-Windows-DNSServer/Analytical'

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Stop and unregister scheduled task')) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
}
if ((Test-Path -LiteralPath $InstallDir) -and $PSCmdlet.ShouldProcess($InstallDir, 'Remove program folder')) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}
if ($DisableAnalyticalLog -and $PSCmdlet.ShouldProcess($logName, 'Disable log')) {
    & wevtutil.exe sl $logName /e:false | Out-Null
}
if ($RemoveData -and (Test-Path -LiteralPath $DataDir) -and $PSCmdlet.ShouldProcess($DataDir, 'Delete data folder (key, bookmark, log)')) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
}
Write-Output 'Uninstalled.'
