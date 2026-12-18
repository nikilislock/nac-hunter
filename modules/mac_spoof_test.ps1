#Requires -RunAsAdministrator
# NAC MAC spoofing testi
# ADIMLAR: orijinal MAC'i kaydet, sahte MAC'e gec, ne olur bak, orijinali geri yukle

$adapterName = 'Ethernet'
$spoofedMac  = ''   # Set the authorized test device's MAC before running.
if (-not $spoofedMac) { throw 'Set $spoofedMac to an authorized test MAC before running this module.' }
$logFile     = Join-Path $PSScriptRoot 'mac_spoof_test.log'

function Log($msg) {
    $line = "[{0:HH:mm:ss}] {1}" -f (Get-Date), $msg
    Write-Host $line
    Add-Content -Path $logFile -Value $line -Encoding utf8
}

"=== MAC SPOOF TEST $(Get-Date) ===" | Set-Content -Path $logFile -Encoding utf8

$a = Get-NetAdapter -Name $adapterName
$originalMac = $a.MacAddress
Log "Orijinal MAC: $originalMac"
Log "Hedef sahte MAC: $spoofedMac"

Log "ONCE ipconfig (adapter):"
(ipconfig /all) -split "`r?`n" | Where-Object { $_ -match 'Ethernet adapter Ethernet' -or $_ -match 'Physical Address|IPv4 Address|Default Gateway|DHCP|Autoconfiguration IPv4' } | ForEach-Object { Log "  $_" }

Log "MAC degisimi deneniyor..."
try {
    Set-NetAdapter -Name $adapterName -MacAddress $spoofedMac -Confirm:$false -ErrorAction Stop
    Log "Set-NetAdapter BASARILI"
} catch {
    Log "Set-NetAdapter BASARISIZ: $_"
    Log "Alternatif: driver OUI kisiti olabilir. registry yolu denenebilir."
    return
}

Log "Adapter restart..."
Restart-NetAdapter -Name $adapterName -Confirm:$false
Start-Sleep -Seconds 10

$new = Get-NetAdapter -Name $adapterName
Log "Yeni aktif MAC: $($new.MacAddress)"

Log "20 saniye DHCP/auth bekleniyor..."
Start-Sleep -Seconds 20

Log "SONRA ipconfig (adapter):"
(ipconfig /all) -split "`r?`n" | Where-Object { $_ -match 'Ethernet adapter Ethernet' -or $_ -match 'Physical Address|IPv4 Address|Default Gateway|DHCP|Autoconfiguration IPv4' } | ForEach-Object { Log "  $_" }

Log "ARP tablosu (ethernet):"
(arp -a) -split "`r?`n" | ForEach-Object { Log "  $_" }

Log "---"
Log "Orijinal MAC geri yukleniyor: $originalMac"
try {
    Set-NetAdapter -Name $adapterName -MacAddress $originalMac -Confirm:$false -ErrorAction Stop
    Restart-NetAdapter -Name $adapterName -Confirm:$false
    Log "Geri yukleme BASARILI"
} catch {
    Log "Geri yukleme BASARISIZ: $_"
    Log "ELLE duzeltmek icin: Device Manager -> Ethernet -> Properties -> Advanced -> Network Address = (clear) veya '$originalMac'"
}

Log "=== BITTI === Log: $logFile"
