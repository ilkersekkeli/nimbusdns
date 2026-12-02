# Pester 3.4+ tests for the Windows collector (Windows PowerShell 5.1).
# Run:  Invoke-Pester .\collector\windows\tests
# The end-to-end block needs node and openssl (Git for Windows ships one) and
# talks to a local mock of the NimbusDNS ingest endpoint over HTTPS.
# Snapshots (wevtutil on the real Analytical log) need a DNS server and are
# verified in the field; here spool files are simulated.

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $here '..\NimbusDnsCollector.ps1')
$fixtures = Join-Path $here 'fixtures'
$xml257 = Get-Content -Raw -Encoding UTF8 (Join-Path $fixtures 'event-257-cache.xml')
$xml256 = Get-Content -Raw -Encoding UTF8 (Join-Path $fixtures 'event-256-query.xml')

function New-Event257 {
    # Variant of the 257 fixture with a different record id / client / name / time.
    param([long]$RecordId, [string]$Client, [string]$QName, [string]$Time = '2026-12-01T18:10:05.1234567Z')
    $x = $xml257 -replace '<EventRecordID>\d+</EventRecordID>', "<EventRecordID>$RecordId</EventRecordID>"
    $x = $x -replace '(<Data Name="Destination">)[^<]*', "`${1}$Client"
    $x = $x -replace '(<Data Name="QNAME">)[^<]*', "`${1}$QName"
    $x = $x -replace 'SystemTime="[^"]*"', "SystemTime=`"$Time`""
    return $x
}

function New-TestConfig {
    param([string]$Dir, [string]$Url = 'https://127.0.0.1:1', [string]$Thumbprint = '', [int]$BatchSize = 100)
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $cfgPath = Join-Path $Dir 'config.json'
    @{ ServerUrl = $Url; CertificateThumbprint = $Thumbprint; SourceName = 'DC01'; BatchSize = $BatchSize } |
        ConvertTo-Json | Set-Content -LiteralPath $cfgPath -Encoding UTF8
    return Read-CollectorConfig -Path $cfgPath
}

# Simulated spool: file name -> event XML list (the reader ignores file contents).
$script:spool = @{}
function Add-SpoolFile {
    param($Config, [string]$Name, [string[]]$Events)
    New-Item -ItemType Directory -Force -Path $Config.SpoolDir | Out-Null
    Set-Content -LiteralPath (Join-Path $Config.SpoolDir $Name) -Value 'x'
    $script:spool[$Name] = $Events
}
$script:fakeReader = { param($path) $script:spool[(Split-Path -Leaf $path)] }

Describe 'ConvertFrom-DnsEventXml' {
    It 'reads Destination, QNAME, QTYPE and time from the event XML' {
        $e = ConvertFrom-DnsEventXml -Xml $xml257
        $e.Usable | Should Be $true
        $e.Client | Should Be '192.0.2.54'
        $e.QName | Should Be 'www.mynet.com.'
        $e.QType | Should Be 1
        $e.RecordId | Should Be 1001
        # 9 fractional digits in SystemTime are cut to 7 (100 ns ticks)
        $e.Time | Should Be '2026-12-01T18:10:05.1234567Z'
        $e.Id | Should Be ('DC01.corp.local|Microsoft-Windows-DNSServer/Analytical|1001|{0}' -f $e.TimeTicks)
    }

    It 'uses spool file name and position for the id when given' {
        $e = ConvertFrom-DnsEventXml -Xml $xml257 -KeyPrefix 'snap-20261201181005000' -Index 7
        $e.Id | Should Be ('DC01.corp.local|snap-20261201181005000|7|{0}' -f $e.TimeTicks)
    }

    It 'skips other event ids but still reports the record id' {
        $e = ConvertFrom-DnsEventXml -Xml $xml256
        $e.Usable | Should Be $false
        $e.RecordId | Should Be 1000
        $e.Reason | Should Be 'event id 256'
    }

    It 'tolerates a missing EventRecordID' {
        $x = $xml257 -replace '<EventRecordID>\d+</EventRecordID>', ''
        $e = ConvertFrom-DnsEventXml -Xml $x -KeyPrefix 'snap-1' -Index 0
        $e.Usable | Should Be $true
        $e.RecordId | Should Be 0
    }

    It 'ignores the localised message text' {
        # A rendered (Turkish) message naming another IP must not be used.
        $withMessage = $xml257 -replace '</Event>', '<RenderingInfo Culture="tr-TR"><Message>Yanıt gönderildi: 99.99.99.99 sahte.example.</Message></RenderingInfo></Event>'
        $e = ConvertFrom-DnsEventXml -Xml $withMessage
        $e.Client | Should Be '192.0.2.54'
        $e.QName | Should Be 'www.mynet.com.'
    }

    It 'rejects an event without QNAME' {
        $x = $xml257 -replace '<Data Name="QNAME">[^<]*</Data>', ''
        $e = ConvertFrom-DnsEventXml -Xml $x
        $e.Usable | Should Be $false
        $e.Reason | Should Be 'missing QNAME'
    }

    It 'reads the answer status fields (RCODE, Zone, PacketData)' {
        $e = ConvertFrom-DnsEventXml -Xml $xml257
        $e.RCode | Should Be 0
        $e.Zone | Should Be '..Cache'
        $e.Packet | Should Be '0x1234818000010001000000000377777705'
    }

    It 'sends the packet only for A/AAAA and tolerates missing status fields' {
        $ptr = $xml257 -replace '<Data Name="QTYPE">1</Data>', '<Data Name="QTYPE">12</Data>'
        (ConvertFrom-DnsEventXml -Xml $ptr).Packet | Should Be $null
        $bare = $xml257 -replace '<Data Name="(RCODE|Zone|PacketData)">[^<]*</Data>', ''
        $e = ConvertFrom-DnsEventXml -Xml $bare
        $e.Usable | Should Be $true
        $e.RCode | Should Be $null
        $e.Zone | Should Be $null
        $e.Packet | Should Be $null
    }

    It 'accepts IPv6 and ip:port destinations' {
        (ConvertFrom-DnsEventXml -Xml (New-Event257 -RecordId 5 -Client 'fe80::1' -QName 'a.com.')).Client | Should Be 'fe80::1'
        (ConvertFrom-DnsEventXml -Xml (New-Event257 -RecordId 6 -Client '192.0.2.61:5353' -QName 'a.com.')).Client | Should Be '192.0.2.61'
    }
}

Describe 'Get-SpoolBytes' {
    It 'is 0 for a missing or empty spool (StrictMode)' {
        Set-StrictMode -Version 2.0
        $dir = Join-Path $TestDrive 'empty-spool'
        Get-SpoolBytes $dir | Should Be 0
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Get-SpoolBytes $dir | Should Be 0
    }

    It 'sums only snapshot files' {
        $dir = Join-Path $TestDrive 'full-spool'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $dir 'snap-1.etl'), (New-Object byte[] 100))
        [IO.File]::WriteAllBytes((Join-Path $dir 'snap-2.etl'), (New-Object byte[] 50))
        [IO.File]::WriteAllBytes((Join-Path $dir 'other.txt'), (New-Object byte[] 999))
        Get-SpoolBytes $dir | Should Be 150
    }
}

Describe 'Invoke-SpoolProcessing (no network)' {
    $cfg = New-TestConfig -Dir (Join-Path $TestDrive 'spool-test') -BatchSize 2
    $script:sent = New-Object System.Collections.Generic.List[object]
    $script:status = 200
    $script:failAfter = -1   # fail the Nth call (0-based); -1 = never
    $script:calls = 0
    $sender = {
        param($c, $k, $events)
        $ok = $script:status -eq 200 -and $script:calls -ne $script:failAfter
        $script:calls++
        if ($ok) { foreach ($e in $events) { $script:sent.Add($e) } }
        $st = if ($ok) { 200 } else { 503 }
        [pscustomobject]@{ Status = $st; Body = ''; Error = '' }
    }
    Add-SpoolFile $cfg 'snap-001.etl' @(
        (New-Event257 -RecordId 1 -Client '192.0.2.54' -QName 'www.mynet.com.'),
        $xml256,
        (New-Event257 -RecordId 3 -Client '192.0.2.61' -QName 'www.mynet.com.'),
        (New-Event257 -RecordId 4 -Client '192.0.2.70' -QName 'news.example.')
    )

    It 'keeps the snapshot when NimbusDNS is unreachable' {
        $script:status = 503
        $r = Invoke-SpoolProcessing -Config $cfg -ApiKey ('k' * 32) -FileReader $script:fakeReader -Sender $sender
        $r.Error | Should Not BeNullOrEmpty
        (Test-Path (Join-Path $cfg.SpoolDir 'snap-001.etl')) | Should Be $true
        $script:sent.Count | Should Be 0
    }

    It 'after a failure in the middle of a file, resumes from the saved offset' {
        $script:status = 200; $script:calls = 0; $script:failAfter = 1   # 1st batch ok, 2nd fails
        $r = Invoke-SpoolProcessing -Config $cfg -ApiKey ('k' * 32) -FileReader $script:fakeReader -Sender $sender
        $r.Sent | Should Be 2
        $state = Read-CollectorState -Path $cfg.StatePath
        $state.File | Should Be 'snap-001.etl'
        $state.Offset | Should Be 2
        # Collector restarts: only the remaining event is sent, then the file goes.
        $script:failAfter = -1
        $r2 = Invoke-SpoolProcessing -Config $cfg -ApiKey ('k' * 32) -FileReader $script:fakeReader -Sender $sender
        $r2.Sent | Should Be 1
        $r2.Files | Should Be 1
        (Test-Path (Join-Path $cfg.SpoolDir 'snap-001.etl')) | Should Be $false
        $script:sent.Count | Should Be 3
        (($script:sent | ForEach-Object Client | Sort-Object -Unique) -join ',') | Should Be '192.0.2.54,192.0.2.61,192.0.2.70'
        (Read-CollectorState -Path $cfg.StatePath).File | Should Be ''
    }

    It 'sends files oldest first and skips non-257 events' {
        $script:sent.Clear()
        Add-SpoolFile $cfg 'snap-003.etl' @((New-Event257 -RecordId 1 -Client '192.0.2.3' -QName 'c.com.'))
        Add-SpoolFile $cfg 'snap-002.etl' @($xml256, (New-Event257 -RecordId 1 -Client '192.0.2.2' -QName 'b.com.'))
        $r = Invoke-SpoolProcessing -Config $cfg -ApiKey ('k' * 32) -FileReader $script:fakeReader -Sender $sender
        $r.Files | Should Be 2
        $r.Skipped | Should Be 1
        ($script:sent | ForEach-Object Client) -join ',' | Should Be '192.0.2.2,192.0.2.3'
    }

    It 'gives events in different snapshots different ids even with equal record ids' {
        $a = ConvertFrom-DnsEventXml -Xml (New-Event257 -RecordId 1 -Client '192.0.2.2' -QName 'b.com.') -KeyPrefix 'snap-002' -Index 1
        $b = ConvertFrom-DnsEventXml -Xml (New-Event257 -RecordId 1 -Client '192.0.2.2' -QName 'b.com.') -KeyPrefix 'snap-003' -Index 1
        $a.Id | Should Not Be $b.Id
    }
}

$node = Get-Command node -ErrorAction SilentlyContinue
$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl -and (Test-Path 'C:\Program Files\Git\usr\bin\openssl.exe')) { $openssl = Get-Item 'C:\Program Files\Git\usr\bin\openssl.exe' }

Describe 'End-to-end over HTTPS (mock NimbusDNS)' {
    if (-not $node -or -not $openssl) {
        It 'needs node and openssl' { Set-TestInconclusive 'node or openssl not found' }
        return
    }
    $work = Join-Path $TestDrive 'e2e'
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $certPem = Join-Path $work 'cert.pem'; $keyPem = Join-Path $work 'key.pem'
    $opensslPath = if ($openssl -is [System.Management.Automation.CommandInfo]) { $openssl.Source } else { $openssl.FullName }
    $env:MSYS_NO_PATHCONV = '1'   # keep Git's msys openssl from rewriting "/CN=..."
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'   # openssl writes progress to stderr
    & $opensslPath req -x509 -newkey rsa:2048 -nodes -keyout $keyPem -out $certPem -days 1 -subj '/CN=127.0.0.1' 2>&1 | Out-Null
    $ErrorActionPreference = $eap
    $thumb = (New-Object Security.Cryptography.X509Certificates.X509Certificate2($certPem)).Thumbprint
    $ingestKey = 'e2e-ingest-key-0123456789abcdef-0123'
    $port = Get-Random -Minimum 20000 -Maximum 40000
    $pairingCode = 'pair-code-0123456789abcdef'
    $server = Start-Process -FilePath $node.Source -ArgumentList @((Join-Path $here 'mock-ingest-server.js'), $port, $certPem, $keyPem, $ingestKey, $pairingCode) -PassThru -WindowStyle Hidden
    try {
        $deadline = (Get-Date).AddSeconds(10)
        while ((Get-Date) -lt $deadline) {
            try { $c = New-Object Net.Sockets.TcpClient('127.0.0.1', $port); $c.Close(); break } catch { Start-Sleep -Milliseconds 200 }
        }
        $url = "https://127.0.0.1:$port"
        $cfg = New-TestConfig -Dir (Join-Path $work 'data') -Url $url -Thumbprint $thumb
        $script:e2eUrl = $url
        $script:e2eThumb = $thumb
        $rows = {
            $r = [NimbusCollector.Http]::Post("$($script:e2eUrl)/__rows", 'x', '{}', $script:e2eThumb, 5000)
            # PS 5.1 emits a JSON array as one object; enumerate it.
            @(($r.Body | ConvertFrom-Json) | ForEach-Object { $_ })
        }
        $twoDevices = @(
            (New-Event257 -RecordId 21 -Client '192.0.2.54' -QName 'www.mynet.com.' -Time '2026-12-01T18:10:00.0000000Z'),
            (New-Event257 -RecordId 22 -Client '192.0.2.61' -QName 'www.mynet.com.' -Time '2026-12-01T18:10:01.0000000Z')
        )

        It 'rejects a wrong key and keeps the snapshot' {
            Add-SpoolFile $cfg 'snap-100.etl' $twoDevices
            $r = Invoke-SpoolProcessing -Config $cfg -ApiKey ('wrong-key-' * 4) -FileReader $script:fakeReader
            $r.Status | Should Be 401
            (Test-Path (Join-Path $cfg.SpoolDir 'snap-100.etl')) | Should Be $true
            @(& $rows).Count | Should Be 0
        }

        It 'accepts a SHA-256 pin (the format the panel shows) and reads it with kur.ps1' {
            $raw = (New-Object Security.Cryptography.X509Certificates.X509Certificate2($certPem)).RawData
            $sha = [Security.Cryptography.SHA256]::Create()
            $sha256 = [BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-', '')
            $r = [NimbusCollector.Http]::Post("$url/api/ingest/client-queries", $ingestKey, '{"events":[]}', $sha256, 5000)
            $r.Status | Should Be 200
            $bad = [NimbusCollector.Http]::Post("$url/api/ingest/client-queries", $ingestKey, '{"events":[]}', ('0' * 64), 5000)
            $bad.Status | Should Be 0
            $mockPort = $port
            . (Join-Path $here '..\kur.ps1')
            $c = Get-ServerCertificate -HostName '127.0.0.1' -Port $mockPort
            $c.Sha256 | Should Be $sha256
            $c.Sha1 | Should Be $thumb
            (Test-PinMatch -Cert $c -Pin $sha256.ToLower()) | Should Be $true
            (Test-PinMatch -Cert $c -Pin ('0' * 64)) | Should Be $false
        }

        It 'exchanges a pairing code for the key exactly once' {
            $body = '{"code":"pair-code-0123456789abcdef"}'
            $first = [NimbusCollector.Http]::Post("$url/api/ingest/pair", '', $body, $thumb, 5000)
            $first.Status | Should Be 200
            ($first.Body | ConvertFrom-Json).data.key | Should Be $ingestKey
            $again = [NimbusCollector.Http]::Post("$url/api/ingest/pair", '', $body, $thumb, 5000)
            $again.Status | Should Be 401
        }

        It 'refuses a server whose certificate does not match the pinned thumbprint' {
            $bad = New-TestConfig -Dir (Join-Path $work 'badpin') -Url $url -Thumbprint ('00' * 20)
            $r = Send-ClientQueryBatch -Config $bad -ApiKey $ingestKey -Events @()
            $r.Status | Should Be 0
        }

        It 'delivers two devices querying the same name as two client IPs' {
            $r = Invoke-SpoolProcessing -Config $cfg -ApiKey $ingestKey -FileReader $script:fakeReader
            $r.Status | Should Be 200
            $r.Sent | Should Be 2
            $got = @(& $rows)
            $got.Count | Should Be 2
            (($got | ForEach-Object client | Sort-Object) -join ',') | Should Be '192.0.2.54,192.0.2.61'
            ($got | Select-Object -First 1).time | Should Be '2026-12-01T18:10:00.0000000Z'
        }

        It 'does not duplicate when a restart re-sends an already delivered snapshot' {
            # Crash after the server accepted the batch but before the file was
            # deleted: the same snapshot is processed again.
            Add-SpoolFile $cfg 'snap-100.etl' $twoDevices
            Save-CollectorState -Path $cfg.StatePath -State ([pscustomobject]@{ File = ''; Offset = 0; LastSentUtc = '' })
            $r = Invoke-SpoolProcessing -Config $cfg -ApiKey $ingestKey -FileReader $script:fakeReader
            $r.Status | Should Be 200
            @(& $rows).Count | Should Be 2
        }

        It 'keeps snapshots through an outage and delivers them afterwards' {
            Add-SpoolFile $cfg 'snap-101.etl' @((New-Event257 -RecordId 1 -Client '192.0.2.70' -QName 'news.example.' -Time '2026-12-01T18:11:00.0000000Z'))
            [NimbusCollector.Http]::Post("$url/__down", 'x', 'true', $thumb, 5000) | Out-Null
            $down = Invoke-SpoolProcessing -Config $cfg -ApiKey $ingestKey -FileReader $script:fakeReader
            $down.Status | Should Be 503
            (Test-Path (Join-Path $cfg.SpoolDir 'snap-101.etl')) | Should Be $true
            [NimbusCollector.Http]::Post("$url/__down", 'x', 'false', $thumb, 5000) | Out-Null
            $up = Invoke-SpoolProcessing -Config $cfg -ApiKey $ingestKey -FileReader $script:fakeReader
            $up.Sent | Should Be 1
            @(& $rows).Count | Should Be 3
            (Test-Path (Join-Path $cfg.SpoolDir 'snap-101.etl')) | Should Be $false
        }
    } finally {
        if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    }
}
