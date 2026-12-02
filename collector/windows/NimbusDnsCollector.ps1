<#
.SYNOPSIS
    NimbusDNS client query collector for Windows DNS Server.

.DESCRIPTION
    Sends successful DNS responses (Event ID 257 of the
    Microsoft-Windows-DNSServer/Analytical log) to NimbusDNS over HTTPS:
    client IP, query name, query type and the event's own time.

    Windows does not allow reading an analytic log while it is enabled, so
    the collector takes snapshots: every SnapshotSeconds it disables the log,
    copies its .etl file into a local spool folder, clears the log and enables
    it again (the log is off for a fraction of a second). Spool files are then
    read at leisure and sent in batches; a file is deleted only after all of
    its events were accepted. Progress inside a file is saved after each
    accepted batch, and every event carries a stable id, so a re-sent batch
    after a crash or outage is deduplicated by NimbusDNS.

    - Fields come from the event XML (EventData Name="Destination" / "QNAME" /
      "QTYPE"), never from the localised message text.

    Runs as a loop (scheduled task as SYSTEM). See docs/client-queries.md.

.PARAMETER ConfigPath
    Path to config.json.

.PARAMETER Once
    Take one snapshot, send what is spooled, then exit (for testing).

.PARAMETER TestConnection
    Send an empty batch to check URL, TLS and key, then exit.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $env:ProgramData 'NimbusDnsCollector\config.json'),
    [switch]$Once,
    [switch]$TestConnection
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:LogPath = $null   # set by Start-Collector from the config
$script:IngestPath = '/api/ingest/client-queries'
$script:DefaultLogName = 'Microsoft-Windows-DNSServer/Analytical'

# -----------------------------------------------------------------------------
# Configuration and state
# -----------------------------------------------------------------------------

function Read-CollectorConfig {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Config file not found: $Path" }
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    $dataDir = Split-Path -Parent $Path
    $cfg = [ordered]@{
        ServerUrl             = ''
        ApiKeyPath            = (Join-Path $dataDir 'apikey.txt')
        CertificateThumbprint = ''
        LogName               = $script:DefaultLogName
        SourceName            = $env:COMPUTERNAME
        BatchSize             = 500
        PollSeconds           = 5
        SnapshotSeconds       = 15
        SpoolDir              = (Join-Path $dataDir 'spool')
        MaxSpoolMB            = 1024
        StatePath             = (Join-Path $dataDir 'state.json')
        LogPath               = (Join-Path $dataDir 'collector.log')
        TimeoutSeconds        = 30
    }
    foreach ($p in $raw.PSObject.Properties) {
        if ($cfg.Contains($p.Name) -and $null -ne $p.Value -and "$($p.Value)" -ne '') { $cfg[$p.Name] = $p.Value }
    }
    $uri = $null
    if (-not [Uri]::TryCreate([string]$cfg.ServerUrl, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https') {
        throw "ServerUrl must be an absolute https:// URL (got '$($cfg.ServerUrl)')"
    }
    $cfg.BatchSize = [Math]::Max(1, [Math]::Min(5000, [int]$cfg.BatchSize))
    $cfg.PollSeconds = [Math]::Max(1, [int]$cfg.PollSeconds)
    $cfg.SnapshotSeconds = [Math]::Max(5, [int]$cfg.SnapshotSeconds)
    $cfg.CertificateThumbprint = ([string]$cfg.CertificateThumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    return [pscustomobject]$cfg
}

function Read-ApiKey {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "API key file not found: $Path" }
    $key = (Get-Content -LiteralPath $Path -Raw -Encoding UTF8).Trim()
    if ($key.Length -lt 32) { throw "API key in $Path is shorter than 32 characters" }
    return $key
}

function Read-CollectorState {
    # File: spool file being sent; Offset: usable events of it already accepted.
    param([Parameter(Mandatory)][string]$Path)
    $state = [pscustomobject]@{ File = ''; Offset = 0; LastSentUtc = '' }
    if (Test-Path -LiteralPath $Path) {
        $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($n in 'File', 'Offset', 'LastSentUtc') {
            if ($raw.PSObject.Properties[$n]) { $state.$n = $raw.$n }
        }
        $state.Offset = [int]$state.Offset
        $state.File = [string]$state.File
    }
    return $state
}

function Save-CollectorState {
    # Write to a temp file and swap it in, so a crash never leaves a torn file.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$State)
    $json = $State | ConvertTo-Json -Compress
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $Path) {
        # [NullString]: a plain $null would be passed as "" (invalid path).
        [IO.File]::Replace($tmp, $Path, [System.Management.Automation.Language.NullString]::Value)
    } else {
        [IO.File]::Move($tmp, $Path)
    }
}

function Write-CollectorLog {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($script:LogPath) {
        try {
            if ((Test-Path -LiteralPath $script:LogPath) -and (Get-Item -LiteralPath $script:LogPath).Length -gt 10MB) {
                Move-Item -LiteralPath $script:LogPath -Destination "$($script:LogPath).1" -Force
            }
            Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
        } catch { }
    }
    Write-Verbose $line
}

# -----------------------------------------------------------------------------
# Event parsing (from the event XML, not the localised message)
# -----------------------------------------------------------------------------

function ConvertTo-UtcTicks {
    # Windows writes SystemTime with 7 or 9 fractional digits; [DateTime]
    # parsing only takes 7. Parse the parts by hand.
    param([Parameter(Mandatory)][string]$SystemTime)
    $m = [regex]::Match($SystemTime.Trim(), '^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z$')
    if (-not $m.Success) { throw "Unrecognised SystemTime '$SystemTime'" }
    $g = $m.Groups
    $dt = [DateTime]::new([int]$g[1].Value, [int]$g[2].Value, [int]$g[3].Value, [int]$g[4].Value, [int]$g[5].Value, [int]$g[6].Value, [DateTimeKind]::Utc)
    $frac = $g[7].Value
    if ($frac) { $frac = ($frac + '0000000').Substring(0, 7) } else { $frac = '0' }
    return $dt.Ticks + [long]$frac
}

function Get-ClientAddress {
    # Destination is normally a bare IP; tolerate ip:port and [v6]:port.
    param([string]$Value)
    if (-not $Value) { return $null }
    $v = $Value.Trim()
    $ip = $null
    if ([Net.IPAddress]::TryParse($v, [ref]$ip)) { return $ip }
    $m = [regex]::Match($v, '^\[(.+)\]:\d+$')
    if ($m.Success -and [Net.IPAddress]::TryParse($m.Groups[1].Value, [ref]$ip)) { return $ip }
    $m = [regex]::Match($v, '^(\d{1,3}(?:\.\d{1,3}){3}):\d+$')
    if ($m.Success -and [Net.IPAddress]::TryParse($m.Groups[1].Value, [ref]$ip)) { return $ip }
    return $null
}

function ConvertFrom-DnsEventXml {
    <#
      Parses one event's XML. Usable = $true for an Event 257 with valid
      Destination, QNAME and QTYPE; Reason says why one was skipped.
      -KeyPrefix / -Index (spool file name and position) make the id stable
      for a given spool file; without them the EventRecordID is used.
    #>
    param([Parameter(Mandatory)][string]$Xml, [string]$KeyPrefix = '', [int]$Index = 0)
    $doc = New-Object Xml.XmlDocument
    $doc.LoadXml($Xml)
    $sys = "/*[local-name()='Event']/*[local-name()='System']"
    $text = {
        param($name)
        $n = $doc.SelectSingleNode("$sys/*[local-name()='$name']")
        if ($n) { $n.InnerText.Trim() } else { '' }
    }

    $recordText = & $text 'EventRecordID'
    $recordId = [long]0
    [void][long]::TryParse($recordText, [ref]$recordId)
    $eventId = 0
    [void][int]::TryParse((& $text 'EventID'), [ref]$eventId)
    $timeAttr = $doc.SelectSingleNode("$sys/*[local-name()='TimeCreated']/@SystemTime")
    $computer = & $text 'Computer'
    if (-not $computer) { $computer = $env:COMPUTERNAME }
    $channel = & $text 'Channel'
    if (-not $channel) { $channel = $script:DefaultLogName }

    $data = @{}
    foreach ($d in $doc.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData' or local-name()='UserData']//*[local-name()='Data'][@Name]")) {
        $data[$d.GetAttribute('Name')] = $d.InnerText
    }

    $result = [pscustomobject]@{
        Usable    = $false
        Reason    = ''
        RecordId  = $recordId
        TimeTicks = [long]0
        Id        = ''
        Time      = ''
        Client    = ''
        QName     = ''
        QType     = 0
        RCode     = $null
        Zone      = $null
        Packet    = $null
    }

    if ($eventId -ne 257) { $result.Reason = "event id $eventId"; return $result }
    if ($null -eq $timeAttr) { $result.Reason = 'no TimeCreated'; return $result }
    foreach ($f in 'Destination', 'QNAME', 'QTYPE') {
        if (-not $data.ContainsKey($f) -or [string]::IsNullOrWhiteSpace($data[$f])) { $result.Reason = "missing $f"; return $result }
    }
    $ip = Get-ClientAddress $data['Destination']
    if ($null -eq $ip) { $result.Reason = "bad Destination '$($data['Destination'])'"; return $result }
    $qtype = 0
    if (-not [int]::TryParse($data['QTYPE'].Trim(), [ref]$qtype) -or $qtype -lt 0 -or $qtype -gt 65535) {
        $result.Reason = "bad QTYPE '$($data['QTYPE'])'"; return $result
    }

    $ticks = ConvertTo-UtcTicks $timeAttr.Value
    $result.Usable = $true
    $result.TimeTicks = $ticks
    if ($KeyPrefix) {
        $result.Id = '{0}|{1}|{2}|{3}' -f $computer, $KeyPrefix, $Index, $ticks
    } else {
        $result.Id = '{0}|{1}|{2}|{3}' -f $computer, $channel, $recordId, $ticks
    }
    $result.Time = [DateTime]::new($ticks, [DateTimeKind]::Utc).ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', [Globalization.CultureInfo]::InvariantCulture)
    $result.Client = $ip.ToString()
    $result.QName = $data['QNAME'].Trim()
    $result.QType = $qtype
    # The DC's own answer, for the row's status (answered / blocked /
    # nxdomain / error). The packet is only needed to spot a blocked A/AAAA
    # answer (0.0.0.0 / ::), so other types do not carry it.
    $rcode = 0
    if ($data.ContainsKey('RCODE') -and [int]::TryParse("$($data['RCODE'])".Trim(), [ref]$rcode) -and $rcode -ge 0 -and $rcode -le 65535) {
        $result.RCode = $rcode
    }
    if ($data.ContainsKey('Zone') -and -not [string]::IsNullOrWhiteSpace($data['Zone']) -and $data['Zone'].Length -le 255) {
        $result.Zone = $data['Zone'].Trim()
    }
    if (($qtype -eq 1 -or $qtype -eq 28) -and $data.ContainsKey('PacketData')) {
        $packet = "$($data['PacketData'])".Trim()
        if ($packet -and $packet.Length -le 8192) { $result.Packet = $packet }
    }
    return $result
}

# -----------------------------------------------------------------------------
# Snapshots of the Analytical log
# -----------------------------------------------------------------------------

function Get-SpoolFiles {
    param([Parameter(Mandatory)][string]$SpoolDir)
    if (-not (Test-Path -LiteralPath $SpoolDir)) { return @() }
    return @(Get-ChildItem -LiteralPath $SpoolDir -Filter 'snap-*.etl' | Sort-Object Name)
}

function Get-SpoolBytes {
    # Summed by hand: Measure-Object returns nothing for an empty spool,
    # and .Sum on that fails under StrictMode.
    param([Parameter(Mandatory)][string]$SpoolDir)
    [long]$total = 0
    foreach ($f in (Get-SpoolFiles $SpoolDir)) { $total += $f.Length }
    return $total
}

function New-LogSnapshot {
    <#
      Disable the log, copy its file into the spool, clear it, enable it.
      Returns the spool file path, or $null when there was nothing to copy.
      The log is re-enabled in every case.
    #>
    param([Parameter(Mandatory)]$Config)
    $info = Get-WinEvent -ListLog $Config.LogName -ErrorAction Stop
    $source = [Environment]::ExpandEnvironmentVariables([string]$info.LogFilePath)
    New-Item -ItemType Directory -Force -Path $Config.SpoolDir | Out-Null

    if ((Get-SpoolBytes $Config.SpoolDir) -gt [long]$Config.MaxSpoolMB * 1MB) {
        Write-CollectorLog "Spool is over $($Config.MaxSpoolMB) MB (NimbusDNS unreachable?); not taking new snapshots" 'ERROR'
        return $null
    }

    $target = Join-Path $Config.SpoolDir ('snap-{0}.etl' -f (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmssfff'))
    & wevtutil.exe sl $Config.LogName /e:false | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "wevtutil could not disable $($Config.LogName) ($LASTEXITCODE)" }
    $copied = $false
    try {
        if ((Test-Path -LiteralPath $source) -and (Get-Item -LiteralPath $source).Length -gt 0) {
            Copy-Item -LiteralPath $source -Destination $target -Force
            $copied = $true
            & wevtutil.exe cl $Config.LogName | Out-Null
            if ($LASTEXITCODE -ne 0) {
                # Not cleared: drop the copy, the same events are read next time.
                Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
                $copied = $false
                throw "wevtutil could not clear $($Config.LogName) ($LASTEXITCODE)"
            }
        }
    } finally {
        & wevtutil.exe sl $Config.LogName /e:true /q:true | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-CollectorLog "wevtutil could not re-enable $($Config.LogName) ($LASTEXITCODE)" 'ERROR' }
    }
    if ($copied) { return $target }
    return $null
}

function Read-SpoolFileEvents {
    # Event 257 records of a spooled .etl file, oldest first, as XML. Streams
    # to the pipeline so a large snapshot is never held in memory at once.
    param([Parameter(Mandatory)][string]$Path)
    try {
        Get-WinEvent -Path $Path -Oldest -FilterXPath '*[System[EventID=257]]' -ErrorAction Stop |
            ForEach-Object { $_.ToXml() }
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -like '*No events were found*') { return @() }
        throw
    }
}

# -----------------------------------------------------------------------------
# HTTPS sender (C# so certificate pinning works outside a PowerShell runspace)
# -----------------------------------------------------------------------------

if (-not ('NimbusCollector.Http' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace NimbusCollector {
    public class HttpResult {
        public int Status;
        public string Body;
        public string Error;
    }

    public static class Http {
        // Pin: 64 hex = SHA-256 of the certificate (what NimbusDNS shows),
        // 40 hex = Windows SHA-1 thumbprint.
        public static string Sha256Hex(X509Certificate cert) {
            using (var sha = System.Security.Cryptography.SHA256.Create()) {
                return BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "");
            }
        }

        public static bool Matches(X509Certificate cert, string pin) {
            if (cert == null || string.IsNullOrEmpty(pin)) return false;
            string actual = pin.Length == 64 ? Sha256Hex(cert) : cert.GetCertHashString();
            return string.Equals(actual, pin, StringComparison.OrdinalIgnoreCase);
        }

        public static HttpResult Post(string url, string bearer, string json, string pinnedThumbprint, int timeoutMs) {
            var result = new HttpResult();
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST";
            req.ContentType = "application/json; charset=utf-8";
            req.Accept = "application/json";
            req.Headers["Authorization"] = "Bearer " + bearer;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.AllowAutoRedirect = false;
            req.KeepAlive = true;
            if (!string.IsNullOrEmpty(pinnedThumbprint)) {
                string pin = pinnedThumbprint;
                req.ServerCertificateValidationCallback = delegate (object s, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
                    return Matches(cert, pin);
                };
            }
            try {
                byte[] payload = new UTF8Encoding(false).GetBytes(json);
                req.ContentLength = payload.Length;
                using (var s = req.GetRequestStream()) { s.Write(payload, 0, payload.Length); }
                using (var resp = (HttpWebResponse)req.GetResponse()) {
                    result.Status = (int)resp.StatusCode;
                    using (var r = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) { result.Body = r.ReadToEnd(); }
                }
            } catch (WebException ex) {
                var resp = ex.Response as HttpWebResponse;
                if (resp != null) {
                    result.Status = (int)resp.StatusCode;
                    using (var r = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) { result.Body = r.ReadToEnd(); }
                    resp.Close();
                } else {
                    result.Status = 0;
                    result.Error = ex.Status + ": " + ex.Message;
                }
            }
            return result;
        }
    }
}
'@
}

function Send-ClientQueryBatch {
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$ApiKey, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Events)
    $payload = [ordered]@{
        source = [string]$Config.SourceName
        events = @($Events | ForEach-Object {
            [ordered]@{ id = $_.Id; time = $_.Time; client = $_.Client; qname = $_.QName; qtype = $_.QType; rcode = $_.RCode; zone = $_.Zone; packet = $_.Packet }
        })
    }
    $json = ConvertTo-Json -InputObject $payload -Depth 4 -Compress
    $url = ([string]$Config.ServerUrl).TrimEnd('/') + $script:IngestPath
    return [NimbusCollector.Http]::Post($url, $ApiKey, $json, [string]$Config.CertificateThumbprint, [int]$Config.TimeoutSeconds * 1000)
}

# -----------------------------------------------------------------------------
# Sending the spool
# -----------------------------------------------------------------------------

function Invoke-SpoolProcessing {
    <#
      Sends every spool file, oldest first, in batches. After each accepted
      batch the progress (file + offset) is saved; a fully sent file is
      deleted. Stops at the first failed batch and leaves the rest for the
      next call. -FileReader / -Sender can be replaced in tests.
    #>
    param(
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$ApiKey,
        [scriptblock]$FileReader = { param($path) Read-SpoolFileEvents -Path $path },
        [scriptblock]$Sender = { param($cfg, $key, $events) Send-ClientQueryBatch -Config $cfg -ApiKey $key -Events $events }
    )
    $summary = [pscustomobject]@{ Files = 0; Sent = 0; Skipped = 0; Status = 0; Error = '' }
    $failMarker = 'NIMBUS_COLLECTOR_SEND_FAILED'
    foreach ($file in (Get-SpoolFiles $Config.SpoolDir)) {
        $state = Read-CollectorState -Path $Config.StatePath
        $offset = if ($state.File -eq $file.Name) { [int]$state.Offset } else { 0 }

        # Events are read as a stream and sent in batches while reading, so a
        # big snapshot never sits in memory. $usable counts usable events seen;
        # the first $offset of them were accepted earlier and are skipped.
        $batch = New-Object System.Collections.Generic.List[object]
        $i = 0
        $usable = 0
        $flush = {
            if ($batch.Count -eq 0) { return }
            $res = & $Sender $Config $ApiKey $batch.ToArray()
            $summary.Status = [int]$res.Status
            if ($res.Status -lt 200 -or $res.Status -ge 300) {
                $summary.Error = if ($res.Error) { $res.Error } else { "HTTP $($res.Status): $($res.Body)" }
                throw $failMarker
            }
            $summary.Sent += $batch.Count
            $batch.Clear()
            Save-CollectorState -Path $Config.StatePath -State ([pscustomobject]@{
                File = $file.Name; Offset = $usable; LastSentUtc = (Get-Date).ToUniversalTime().ToString('o') })
        }
        try {
            & $FileReader $file.FullName | ForEach-Object {
                $e = ConvertFrom-DnsEventXml -Xml $_ -KeyPrefix $file.BaseName -Index $i
                $i++
                if (-not $e.Usable) { $summary.Skipped++; return }
                $usable++
                if ($usable -le $offset) { return }
                $batch.Add($e)
                if ($batch.Count -ge [int]$Config.BatchSize) { . $flush }
            }
            . $flush
        } catch {
            if ($summary.Error) { return $summary }   # progress kept; retried later
            throw
        }

        Remove-Item -LiteralPath $file.FullName -Force
        Save-CollectorState -Path $Config.StatePath -State ([pscustomobject]@{
            File = ''; Offset = 0; LastSentUtc = (Get-Date).ToUniversalTime().ToString('o') })
        $summary.Files++
    }
    return $summary
}

# -----------------------------------------------------------------------------
# Main loop
# -----------------------------------------------------------------------------

function Start-Collector {
    param([string]$ConfigPath, [switch]$Once, [switch]$TestConnection)
    $cfg = Read-CollectorConfig -Path $ConfigPath
    $script:LogPath = $cfg.LogPath
    $key = Read-ApiKey -Path $cfg.ApiKeyPath

    if ($TestConnection) {
        $res = Send-ClientQueryBatch -Config $cfg -ApiKey $key -Events @()
        if ($res.Status -ge 200 -and $res.Status -lt 300) {
            Write-Output "OK: $($cfg.ServerUrl) accepted the key (HTTP $($res.Status))"
            return
        }
        $msg = if ($res.Error) { $res.Error } else { "HTTP $($res.Status): $($res.Body)" }
        throw "Connection test failed: $msg"
    }

    Write-CollectorLog "Collector started (server $($cfg.ServerUrl), log $($cfg.LogName), snapshot every $($cfg.SnapshotSeconds)s)"
    $backoff = $cfg.PollSeconds
    $lastSnapshot = [DateTime]::MinValue
    while ($true) {
        $sleep = $cfg.PollSeconds
        try {
            if (((Get-Date) - $lastSnapshot).TotalSeconds -ge $cfg.SnapshotSeconds) {
                $lastSnapshot = Get-Date
                $snap = New-LogSnapshot -Config $cfg
                if ($snap) { Write-CollectorLog "Snapshot $(Split-Path -Leaf $snap)" 'DEBUG' }
            }
            $r = Invoke-SpoolProcessing -Config $cfg -ApiKey $key
            if ($r.Error) {
                $level = if ($r.Status -eq 401 -or $r.Status -eq 403 -or $r.Status -eq 503) { 'ERROR' } else { 'WARN' }
                Write-CollectorLog "Send failed, will retry: $($r.Error)" $level
                $backoff = [Math]::Min(300, $backoff * 2)
                $sleep = $backoff
            } else {
                $backoff = $cfg.PollSeconds
                if ($r.Sent -gt 0) { Write-CollectorLog "Sent $($r.Sent) events from $($r.Files) snapshot(s)" }
            }
        } catch {
            Write-CollectorLog "Cycle error: $($_.Exception.Message)" 'ERROR'
            $backoff = [Math]::Min(300, $backoff * 2)
            $sleep = $backoff
        }
        if ($Once) { break }
        Start-Sleep -Seconds $sleep
    }
}

# Run unless dot-sourced (tests dot-source this file to load the functions).
if ($MyInvocation.InvocationName -ne '.') {
    Start-Collector -ConfigPath $ConfigPath -Once:$Once -TestConnection:$TestConnection
}
