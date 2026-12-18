#Requires -RunAsAdministrator
# NAC lab: management yuzey envanteri.
# Amac: yazdigim NAC yazilimi hangi yonetim servislerinin unauth porttan erisilebilir oldugunu bilsin.
# Yontem: sadece TCP connect ve ilk banner byte'larini oku. Hicbir payload, hicbir giris denemesi yok.

# ── Configure these for your network ──
$adapterName = 'Ethernet'
$staticIp    = '192.168.1.200'
$prefix      = 24
$logFile     = Join-Path $PSScriptRoot 'mgmt_surface_check.log'

# Targets discovered via ARP scan. Replace with your network's hosts.
$targets = @('192.168.1.1','192.168.1.2','192.168.1.3')

# Yonetim portlari: her birinin hangi servis oldugunu etikette yazacagim
$ports = @(
    @{p=22;   name='SSH'},
    @{p=23;   name='Telnet'},
    @{p=80;   name='HTTP'},
    @{p=443;  name='HTTPS'},
    @{p=4786; name='Smart Install'},
    @{p=8080; name='HTTP-alt'},
    @{p=8443; name='HTTPS-alt'}
)

function Log($msg) {
    $line = "[{0:HH:mm:ss}] {1}" -f (Get-Date), $msg
    Write-Host $line
    Add-Content -Path $logFile -Value $line -Encoding utf8
}

"=== MGMT SURFACE CHECK $(Get-Date) ===" | Set-Content -Path $logFile -Encoding utf8

# Statik IP ata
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

foreach ($target in $targets) {
    Log ""
    Log "=== Hedef: $target ==="
    foreach ($entry in $ports) {
        $port = $entry.p
        $name = $entry.name
        $tcp = New-Object System.Net.Sockets.TcpClient
        $tcp.ReceiveTimeout = 2000
        $tcp.SendTimeout    = 2000
        try {
            $iar = $tcp.BeginConnect($target, $port, $null, $null)
            $ok  = $iar.AsyncWaitHandle.WaitOne(2000, $false)
            if (-not $ok) {
                $tcp.Close()
                Log ("  port {0,-5} ({1,-13}) -> timeout" -f $port,$name)
                continue
            }
            $tcp.EndConnect($iar)
        } catch {
            try { $tcp.Close() } catch {}
            Log ("  port {0,-5} ({1,-13}) -> kapali/reset" -f $port,$name)
            continue
        }

        # Baglandi, 1.5 saniye banner bekle
        $stream = $tcp.GetStream()
        Start-Sleep -Milliseconds 1500
        $banner = ''
        if ($stream.DataAvailable) {
            $buf = New-Object byte[] 256
            try {
                $n = $stream.Read($buf, 0, 256)
                if ($n -gt 0) {
                    $banner = ([System.Text.Encoding]::ASCII.GetString($buf, 0, $n))
                    $banner = ($banner -replace "[^\x20-\x7e\t]", '.').Trim()
                    if ($banner.Length -gt 100) { $banner = $banner.Substring(0,100) + '...' }
                }
            } catch {}
        }
        $tcp.Close()
        if ($banner) {
            Log ("  port {0,-5} ({1,-13}) -> ACIK   banner: {2}" -f $port,$name,$banner)
        } else {
            Log ("  port {0,-5} ({1,-13}) -> ACIK   (banner yok, servis sessiz veya binary protokol)" -f $port,$name)
        }
    }
}

Log ""
Log "--- Temizlik ---"
Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -eq $staticIp } |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Set-NetIPInterface -InterfaceIndex $ifIndex -Dhcp Enabled -ErrorAction SilentlyContinue
Log "Temizlik bitti"
Log "=== BITTI ==="
