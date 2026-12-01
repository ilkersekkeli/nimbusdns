<#
.SYNOPSIS
    NimbusDNS toplayıcısını tek komutla kurar. DNS sunucusunda yönetici
    PowerShell'de çalıştırın.

    Önerilen: NimbusDNS panelinde İstemci Sorguları → "Toplayıcıyı kur"
    düğmesinin verdiği komutu yapıştırın. O komut -Thumbprint (sertifika
    doğrulaması), -PairingCode (tek kullanımlık kod) ve -Ref (sabit commit)
    içerir; anahtar sorulmaz.

    Elle:  & ([scriptblock]::Create((irm <bu dosyanın raw adresi>))) -Server <NimbusDNS-IP>
           (parmak izi ilk bağlantıda okunur, anahtar sorulur)

    Kaldırma:  ... -Kaldir
#>
param(
    [string]$Server,
    [int]$Port = 8443,
    [string]$Thumbprint,
    [string]$PairingCode,
    [string]$Ref = 'feature/client-queries',
    [string]$Repo = 'ilkersekkeli/nimbusdns',
    [int]$LogSizeMB = 256,
    [switch]$Kaldir
)

$ErrorActionPreference = 'Stop'

function Get-ServerCertificate {
    # Connects once and returns SHA-1 and SHA-256 of the presented certificate.
    param([string]$HostName, [int]$Port)
    $tcp = New-Object Net.Sockets.TcpClient
    try {
        $tcp.Connect($HostName, $Port)
        $accept = [Net.Security.RemoteCertificateValidationCallback] { $true }
        $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, $accept)
        try {
            $ssl.AuthenticateAsClient($HostName, $null, [Security.Authentication.SslProtocols]::Tls12, $false)
            $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $sha256 = [BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-', '') } finally { $sha.Dispose() }
            return [pscustomobject]@{ Sha1 = $cert.Thumbprint; Sha256 = $sha256 }
        } finally { $ssl.Dispose() }
    } finally { $tcp.Close() }
}

function Get-ServerThumbprint {
    param([string]$HostName, [int]$Port)
    (Get-ServerCertificate -HostName $HostName -Port $Port).Sha1
}

function Test-PinMatch {
    param($Cert, [string]$Pin)
    $p = ($Pin -replace '[^0-9A-Fa-f]', '')
    return ($p -ieq $Cert.Sha256) -or ($p -ieq $Cert.Sha1)
}

# Dot-sourced (tests): only load the functions.
if ($MyInvocation.InvocationName -eq '.') { return }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'PowerShell''i "Yönetici olarak çalıştır" ile açıp tekrar deneyin.'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$base = "https://raw.githubusercontent.com/$Repo/$Ref/collector/windows"
$dir = Join-Path $env:TEMP 'nimbus-collector'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
foreach ($f in 'NimbusDnsCollector.ps1', 'Install-NimbusDnsCollector.ps1', 'Uninstall-NimbusDnsCollector.ps1') {
    Invoke-WebRequest "$base/$f" -OutFile (Join-Path $dir $f) -UseBasicParsing
}

if ($Kaldir) {
    & (Join-Path $dir 'Uninstall-NimbusDnsCollector.ps1') -DisableAnalyticalLog
    return
}

if (-not $Server) { $Server = Read-Host 'NimbusDNS IP adresi' }
Write-Host "Sertifika okunuyor: ${Server}:$Port ..."
try {
    $cert = Get-ServerCertificate -HostName $Server -Port $Port
} catch {
    throw "https://${Server}:$Port adresine bağlanılamadı ($($_.Exception.Message)). NimbusDNS çalışıyor ve $Port açık mı?"
}

if ($Thumbprint) {
    if (-not (Test-PinMatch -Cert $cert -Pin $Thumbprint)) {
        throw "Sunucunun sertifikası paneldeki parmak iziyle eşleşmiyor (beklenen $Thumbprint, gelen $($cert.Sha256)). Kurulum durduruldu."
    }
    Write-Host 'Sertifika doğrulandı.' -ForegroundColor Green
    $pin = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
} else {
    Write-Host "Sertifika parmak izi (SHA-256): $($cert.Sha256)" -ForegroundColor Cyan
    Write-Host '(Paneldeki ya da Coolify betiğindeki parmak iziyle aynı olmalı.)'
    $pin = $cert.Sha256
}

$installArgs = @{ ServerUrl = "https://${Server}:$Port"; CertificateThumbprint = $pin; AnalyticalLogMaxSizeMB = $LogSizeMB }

if ($PairingCode) {
    # Load the collector's HTTP helper (pinned HTTPS) and exchange the code for the key.
    . (Join-Path $dir 'NimbusDnsCollector.ps1')
    $body = ConvertTo-Json -InputObject @{ code = $PairingCode } -Compress
    $res = [NimbusCollector.Http]::Post("https://${Server}:$Port/api/ingest/pair", '', $body, $pin, 15000)
    if ($res.Status -ne 200) {
        $why = if ($res.Error) { $res.Error } else { "HTTP $($res.Status)" }
        throw "Eşleştirme başarısız ($why). Kod tek kullanımlıktır ve 10 dakika geçerlidir; panelden yeni komut alın."
    }
    $key = ($res.Body | ConvertFrom-Json).data.key
    $installArgs.ApiKey = ConvertTo-SecureString $key -AsPlainText -Force
    $key = $null
    Write-Host 'Eşleştirme tamam, anahtar alındı.' -ForegroundColor Green
}

& (Join-Path $dir 'Install-NimbusDnsCollector.ps1') @installArgs
Write-Host ''
Write-Host 'Kurulum tamam. Bir istemcide nslookup yapın; birkaç saniye içinde panelde "İstemci Sorguları" sekmesinde görünür.' -ForegroundColor Green
