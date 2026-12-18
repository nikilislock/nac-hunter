#Requires -RunAsAdministrator
# NAC lab: CVE attack-surface envanteri.
# Amac: switch tarafinda CVE-2018-0171 (Smart Install) ve CVE-2017-3881 (CMP via Telnet)
# icin gereken portlarin unauth erisilebilir olup olmadigini gor.
# Hicbir exploit payload'i yok, sadece TCP connect ve ilk byte banner.

# ── Configure these for your network ──
$adapterName = 'Ethernet'
$staticIp    = '192.168.1.200'
$prefix      = 24
$logFile     = Join-Path $PSScriptRoot 'cve_surface_scan.log'

# Targets discovered via ARP scan. Replace with your network's hosts.
$targets = @(
    '192.168.1.1','192.168.1.2','192.168.1.3'
)

# Sadece CVE'ye isaret eden portlar
$ports = @(
    @{p=22;   name='SSH';         note='switch mgmt'},
    @{p=23;   name='Telnet';      note='CMP CVE-2017-3881 vector'},
    @{p=80;   name='HTTP';        note='web mgmt'},
    @{p=443;  name='HTTPS';       note='web mgmt'},
    @{p=4786; name='SmartInstall';note='CVE-2018-0171 vector'}
)

function Log($msg) {
    $line = "[{0:HH:mm:ss}] {1}" -f (Get-Date), $msg
    Write-Host $line
    Add-Content -Path $logFile -Value $line -Encoding utf8
}

"=== CVE SURFACE SCAN $(Get-Date) ===" | Set-Content -Path $logFile -Encoding utf8

$a = Get-NetAdapter -Name $adapterName
$ifIndex = $a.ifIndex
Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -like '169.254.*' -or $_.IPAddress -eq $staticIp } |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
try {
    New-NetIPAddress -InterfaceIndex $ifIndex -IPAddress $staticIp -PrefixLength $prefix -ErrorAction Stop | Out-Null
    Log "Statik IP: $staticIp/$prefix"
} catch { Log "IP hata: $_"; return }

Start-Sleep -Seconds 2

$findings = @()

foreach ($target in $targets) {
    $hostHasOpen = $false
    foreach ($entry in $ports) {
        $port = $entry.p
        $name = $entry.name
        $note = $entry.note
        $tcp = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $tcp.BeginConnect($target, $port, $null, $null)
            $ok  = $iar.AsyncWaitHandle.WaitOne(800, $false)
            if (-not $ok) { $tcp.Close(); continue }
            $tcp.EndConnect($iar)
        } catch { try { $tcp.Close() } catch {}; continue }

        if (-not $hostHasOpen) {
            Log ""
            Log "=== Hedef: $target ==="
            $hostHasOpen = $true
        }

        $stream = $tcp.GetStream()
        Start-Sleep -Milliseconds 800
        $banner = ''
        try {
            if ($stream.DataAvailable) {
                $buf = New-Object byte[] 256
                $n = $stream.Read($buf, 0, 256)
                if ($n -gt 0) {
                    $banner = ([System.Text.Encoding]::ASCII.GetString($buf, 0, $n))
                    $banner = ($banner -replace "[^\x20-\x7e\t]", '.').Trim()
                    if ($banner.Length -gt 80) { $banner = $banner.Substring(0,80) + '...' }
                }
            }
        } catch {}
        $tcp.Close()

        $bannerPart = if ($banner) { "banner=`"$banner`"" } else { "(sessiz)" }
        Log ("  port {0,-5} ({1,-13}) ACIK  [{2}]  {3}" -f $port,$name,$note,$bannerPart)

        $findings += [pscustomobject]@{Host=$target; Port=$port; Service=$name; Note=$note; Banner=$banner}
    }
}

Log ""
Log "=== ÖZET: CVE RISKLERI ==="
$si = $findings | Where-Object { $_.Port -eq 4786 }
if ($si) {
    Log "  🔴 CVE-2018-0171 (Smart Install RCE) riski:"
    foreach ($f in $si) { Log "    - $($f.Host) port 4786 ACIK -> exploit yuzeyi var" }
} else {
    Log "  ✅ Smart Install (port 4786) hic bir host'ta acik degil -> CVE-2018-0171 bu port'tan erisilemez"
}
$tn = $findings | Where-Object { $_.Port -eq 23 }
if ($tn) {
    Log "  🔴 CVE-2017-3881 (CMP Telnet) riski:"
    foreach ($f in $tn) { Log "    - $($f.Host) port 23 ACIK -> telnet surface" }
} else {
    Log "  ✅ Telnet (port 23) hic bir host'ta acik degil -> CVE-2017-3881 bu port'tan erisilemez"
}

$http = $findings | Where-Object { $_.Port -eq 80 -or $_.Port -eq 443 }
if ($http) {
    Log "  ⚠ Web yonetim arayuzu olan host'lar (default parola, eski web stack CVE riski):"
    foreach ($f in $http) { Log "    - $($f.Host):$($f.Port) $($f.Banner)" }
}

Log ""
Log "Toplam acik port: $($findings.Count)"

Log ""
Log "--- Temizlik ---"
Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -eq $staticIp } |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Set-NetIPInterface -InterfaceIndex $ifIndex -Dhcp Enabled -ErrorAction SilentlyContinue
Log "Temizlik bitti"
Log "=== BITTI ==="
