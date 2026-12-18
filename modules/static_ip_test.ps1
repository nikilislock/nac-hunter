#Requires -RunAsAdministrator
# NAC bypass testi: statik IP ile icerideki ag'a giris deneme

# ── Configure these for your network ──
$adapterName = 'Ethernet'
$staticIp    = '192.168.1.200'  # An unused IP on target subnet
$prefix      = 24
$gateway     = '192.168.1.1'    # Gateway / router IP
$logFile     = Join-Path $PSScriptRoot 'static_ip_test.log'

function Log($msg) {
    $line = "[{0:HH:mm:ss}] {1}" -f (Get-Date), $msg
    Write-Host $line
    Add-Content -Path $logFile -Value $line -Encoding utf8
}

"=== STATIK IP TEST $(Get-Date) ===" | Set-Content -Path $logFile -Encoding utf8

$a = Get-NetAdapter -Name $adapterName
$ifIndex = $a.ifIndex
Log "Adapter: $adapterName (ifIndex=$ifIndex)"
Log "Statik IP atanacak: $staticIp/$prefix  gw=$gateway"

# Mevcut IP konfigurasyonunu temizle
try {
    Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -like '169.254.*' -or $_.IPAddress -eq $staticIp } |
        Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetRoute -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
} catch { Log "Temizleme uyarisi: $_" }

# Statik IP ata
try {
    New-NetIPAddress -InterfaceIndex $ifIndex -IPAddress $staticIp -PrefixLength $prefix -DefaultGateway $gateway -ErrorAction Stop | Out-Null
    Log "Statik IP ATANDI"
} catch {
    Log "Statik IP atama HATASI: $_"
    return
}

Start-Sleep -Seconds 3

Log ""
Log "ipconfig ethernet:"
(Get-NetIPAddress -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue) | ForEach-Object {
    Log "  $($_.IPAddress) / $($_.PrefixLength)  ($($_.AddressFamily))"
}

Log ""
Log "=== TEST 1: Gateway ping ($gateway) ==="
$p = Test-Connection -ComputerName $gateway -Count 4 -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue
if ($p) {
    Log "  CEVAP ALINDI: $($p.Count) paket"
    foreach ($r in $p) { Log "    $($r.Address) time=$($r.Latency)ms" }
    Log "  SONUC: GATEWAY'E ULASILIYOR -> NAC bypassed, tam baglanti!"
} else {
    Log "  Gateway'e ping cevabi yok"
}

Log ""
Log "=== TEST 2: Ping discovered hosts ==="
# Replace with hosts discovered via ARP scan
foreach ($t in @('192.168.1.2','192.168.1.3','192.168.1.4')) {
    $p = Test-Connection -ComputerName $t -Count 2 -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue -Quiet
    if ($p) { Log "  $t  -> ULASILIYOR" } else { Log "  $t  -> ulasilmiyor" }
}

Log ""
Log "=== TEST 3: Gateway TCP port tarama (saldirganin servis kesfi) ==="
foreach ($port in 22,23,53,80,443,445,3389,8080,8443,9100) {
    $tcp = Test-NetConnection -ComputerName $gateway -Port $port -WarningAction SilentlyContinue -InformationLevel Quiet -ErrorAction SilentlyContinue
    if ($tcp) {
        Log "  $gateway port $port -> ACIK"
    }
}

Log ""
$internalTarget = '192.168.1.2'  # Replace with discovered internal host
Log "=== TEST 4: TCP port scan on internal host ($internalTarget) ==="
foreach ($port in 22,80,443,445,3389,8080,8443,9100,161,1883) {
    $tcp = Test-NetConnection -ComputerName $internalTarget -Port $port -WarningAction SilentlyContinue -InformationLevel Quiet -ErrorAction SilentlyContinue
    if ($tcp) {
        Log "  $internalTarget port $port -> OPEN"
    }
}

Log ""
Log "=== TEST 5: Kendi NAC yazilimina ulasma denemesi (HTTP gateway) ==="
try {
    $r = Invoke-WebRequest -Uri "http://$gateway/" -TimeoutSec 5 -UseBasicParsing -ErrorAction Stop
    Log "  HTTP cevap: HTTP $($r.StatusCode) - server: $($r.Headers.Server)"
    Log "  Ilk 200 karakter: $($r.Content.Substring(0,[Math]::Min(200,$r.Content.Length)))"
} catch {
    Log "  HTTP erisilmedi: $($_.Exception.Message)"
}

Log ""
Log "--- Temizlik: statik IP kaldiriliyor, APIPA'ya donuluyor ---"
try {
    Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -eq $staticIp } |
        Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetRoute -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -eq $gateway } |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    Set-NetIPInterface -InterfaceIndex $ifIndex -Dhcp Enabled -ErrorAction SilentlyContinue
    Log "Temizlik tamam"
} catch { Log "Temizlik hatasi: $_" }

Log "=== BITTI ==="
