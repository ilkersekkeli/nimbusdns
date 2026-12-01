<#
.SYNOPSIS
    Installs the NimbusDNS client query collector on a Windows DNS server.

.DESCRIPTION
    1. Copies NimbusDnsCollector.ps1 to the install folder.
    2. Creates the data folder (config, key, bookmark, log) readable only by
       SYSTEM and Administrators.
    3. Stores the ingest key (asked interactively, never on the command line).
    4. Enables the Microsoft-Windows-DNSServer/Analytical log with the given
       maximum size (unless -SkipLogSetup).
    5. Registers a scheduled task that runs the collector as SYSTEM at startup
       and restarts it if it stops.

    Run in an elevated PowerShell on the DNS server. Run with -WhatIf first to
    see what would change.

.EXAMPLE
    .\Install-NimbusDnsCollector.ps1 -ServerUrl https://192.0.2.56:8443 -CertificateThumbprint 'AB12...'
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$ServerUrl,
    [string]$CertificateThumbprint = '',
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'NimbusDnsCollector'),
    [string]$DataDir = (Join-Path $env:ProgramData 'NimbusDnsCollector'),
    [int]$AnalyticalLogMaxSizeMB = 1024,
    [int]$BatchSize = 500,
    [int]$PollSeconds = 5,
    [int]$RotateAtPercent = 80,
    [string]$TaskName = 'NimbusDNS Client Query Collector',
    # Key from pairing (kur.ps1). When omitted, the key is asked interactively.
    [SecureString]$ApiKey,
    [switch]$SkipLogSetup,
    [switch]$NoStart
)

$ErrorActionPreference = 'Stop'
$logName = 'Microsoft-Windows-DNSServer/Analytical'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated (Administrator) PowerShell.'
}
if ($ServerUrl -notmatch '^https://') { throw 'ServerUrl must start with https://' }
if (-not (Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue)) {
    throw "Log '$logName' not found. Is the DNS Server role installed on this machine?"
}

$source = Join-Path $PSScriptRoot 'NimbusDnsCollector.ps1'
$target = Join-Path $InstallDir 'NimbusDnsCollector.ps1'

# 0. Reinstall/update: stop a running collector first, otherwise the old
#    process keeps running the old script (the task ignores a second start).
if ((Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) -and
    $PSCmdlet.ShouldProcess($TaskName, 'Stop running collector')) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
        Where-Object { $_.CommandLine -like '*NimbusDnsCollector.ps1*' -and $_.CommandLine -notlike '*-TestConnection*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

# 1. Program files
if ($PSCmdlet.ShouldProcess($InstallDir, 'Copy collector script')) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -LiteralPath $source -Destination $target -Force
}

# 2. Data folder: SYSTEM + Administrators only (the key lives here)
if ($PSCmdlet.ShouldProcess($DataDir, 'Create data folder restricted to SYSTEM and Administrators')) {
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    & icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $DataDir" }
}

# 3. Ingest key
$keyPath = Join-Path $DataDir 'apikey.txt'
if ($PSCmdlet.ShouldProcess($keyPath, 'Store ingest key')) {
    $replace = $true
    if (-not $ApiKey -and (Test-Path -LiteralPath $keyPath)) {
        $answer = Read-Host 'An ingest key is already stored. Replace it? (y/N)'
        $replace = $answer -match '^(y|e)'
    }
    if ($replace) {
        $secure = if ($ApiKey) { $ApiKey } else { Read-Host 'NimbusDNS ingest key' -AsSecureString }
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        if ($plain.Trim().Length -lt 32) { throw 'The key must be at least 32 characters.' }
        [IO.File]::WriteAllText($keyPath, $plain.Trim(), (New-Object Text.UTF8Encoding($false)))
        $plain = $null
    }
}

# Config
$configPath = Join-Path $DataDir 'config.json'
$config = [ordered]@{
    ServerUrl             = $ServerUrl.TrimEnd('/')
    CertificateThumbprint = $CertificateThumbprint
    LogName               = $logName
    SourceName            = $env:COMPUTERNAME
    BatchSize             = $BatchSize
    PollSeconds           = $PollSeconds
    RotateAtPercent       = $RotateAtPercent
}
if ($PSCmdlet.ShouldProcess($configPath, 'Write config')) {
    [IO.File]::WriteAllText($configPath, ($config | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
}

# 4. Analytical log
if (-not $SkipLogSetup -and $PSCmdlet.ShouldProcess($logName, "Enable, max size $AnalyticalLogMaxSizeMB MB")) {
    $bytes = [long]$AnalyticalLogMaxSizeMB * 1MB
    # Size can only be changed while the log is disabled.
    & wevtutil.exe sl $logName /e:false | Out-Null
    & wevtutil.exe sl $logName /ms:$bytes | Out-Null
    & wevtutil.exe sl $logName /e:true /q:true | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "wevtutil failed to enable $logName" }
}

# Connection test before scheduling anything
if ($PSCmdlet.ShouldProcess($ServerUrl, 'Test connection with the stored key')) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $target -ConfigPath $configPath -TestConnection
    if ($LASTEXITCODE -ne 0) { throw 'Connection test failed; fix ServerUrl / certificate / key and run the installer again.' }
}

# 5. Scheduled task (SYSTEM, at startup, restart on failure)
if ($PSCmdlet.ShouldProcess($TaskName, 'Register scheduled task')) {
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$target`" -ConfigPath `"$configPath`""
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $taskPrincipal -Settings $settings `
        -Description 'Sends Windows DNS client queries (Event 257) to NimbusDNS.' -Force | Out-Null
    if (-not $NoStart) { Start-ScheduledTask -TaskName $TaskName }
}

Write-Output "Installed. Log: $(Join-Path $DataDir 'collector.log')  Bookmark: $(Join-Path $DataDir 'state.json')"
