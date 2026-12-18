#Requires -RunAsAdministrator
# SMB + RDP recon (passive/minimal: banner read + null session attempt)
# NON-EXPLOITATION: hic kimlik denemesi yapilmaz, exploit calistirilmaz.

# ── Configure these for your network ──
$adapterName = 'Ethernet'
$staticIp    = '192.168.1.200'
$prefix      = 24
$target      = '192.168.1.1'  # Target host (replace with discovered host)
$logFile     = Join-Path $PSScriptRoot 'smb_rdp_recon.log'

function Log($msg) {
    $line = "[{0:HH:mm:ss}] {1}" -f (Get-Date), $msg
    Write-Host $line
    Add-Content -Path $logFile -Value $line -Encoding utf8
}

"=== SMB/RDP RECON $(Get-Date) ===" | Set-Content -Path $logFile -Encoding utf8

$a = Get-NetAdapter -Name $adapterName
$ifIndex = $a.ifIndex

# Statik IP ata
Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -like '169.254.*' -or $_.IPAddress -eq $staticIp } |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
try {
    New-NetIPAddress -InterfaceIndex $ifIndex -IPAddress $staticIp -PrefixLength $prefix -ErrorAction Stop | Out-Null
    Log "Statik IP atandi: $staticIp/$prefix"
} catch { Log "IP atama hatasi: $_"; return }

Start-Sleep -Seconds 2

Log ""
Log "=== TEST 1: SMB TCP banner (port 445 negotiate paketi) ==="
try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.ReceiveTimeout = 3000
    $tcp.SendTimeout = 3000
    $tcp.Connect($target, 445)
    Log "  Baglanti kuruldu: $target`:445"

    $stream = $tcp.GetStream()
    # SMB2 Negotiate Protocol Request (SMB_COM_NEGOTIATE):
    # NetBIOS Session Service header + SMB2 header + Negotiate body (dialects)
    $negotiate = @(
        0x00,0x00,0x00,0xa4,                          # NBSS length
        0xfe,0x53,0x4d,0x42,                          # ProtocolId "FE SMB" (SMB2)
        0x40,0x00,                                     # StructureSize
        0x00,0x00,                                     # CreditCharge
        0x00,0x00,0x00,0x00,                          # Status
        0x00,0x00,                                     # Command (0x0000 = NEGOTIATE)
        0x00,0x00,                                     # Credits
        0x00,0x00,0x00,0x00,                          # Flags
        0x00,0x00,0x00,0x00,                          # NextCommand
        0,0,0,0,0,0,0,0,                              # MessageId
        0,0,0,0,                                       # Reserved
        0,0,0,0,                                       # TreeId
        0,0,0,0,0,0,0,0,                              # SessionId
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,              # Signature
        0x24,0x00,                                     # StructureSize
        0x05,0x00,                                     # DialectCount
        0x01,0x00,                                     # SecurityMode
        0x00,0x00,                                     # Reserved
        0x7f,0x00,0x00,0x00,                          # Capabilities
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,              # ClientGuid
        0x00,0x00,0x00,0x00,                          # NegotiateContextOffset
        0x00,0x00,                                     # NegotiateContextCount
        0x00,0x00,                                     # Reserved2
        0x02,0x02,                                     # Dialect 2.0.2
        0x10,0x02,                                     # Dialect 2.1.0
        0x00,0x03,                                     # Dialect 3.0.0
        0x02,0x03,                                     # Dialect 3.0.2
        0x11,0x03                                      # Dialect 3.1.1
    )
    $bytes = [byte[]]$negotiate
    $stream.Write($bytes, 0, $bytes.Length)
    Start-Sleep -Milliseconds 500

    $buf = New-Object byte[] 4096
    $n = $stream.Read($buf, 0, $buf.Length)
    Log "  SMB cevabi alindi: $n byte"

    if ($n -gt 70) {
        # Parse response: look at SMB2 header + negotiate response body
        $dialectRevision = [BitConverter]::ToUInt16($buf, 4+64+4)
        $serverGuid = ($buf[4+64+32..(4+64+47)] | ForEach-Object { $_.ToString('x2') }) -join ''
        Log "  SMB dialect: 0x$($dialectRevision.ToString('x4'))"
        Log "  ServerGUID: $serverGuid"
        $hexdump = ($buf[0..63] | ForEach-Object { $_.ToString('x2') }) -join ' '
        Log "  Ilk 64 byte hex: $hexdump"
    }

    $tcp.Close()
} catch {
    Log "  SMB hata: $($_.Exception.Message)"
}

Log ""
Log "=== TEST 2: Null session uzerinden share enum ==="
try {
    $r = net view "\\$target" 2>&1
    foreach ($line in $r) {
        Log "  $line"
    }
} catch {
    Log "  net view hata: $_"
}

Log ""
Log "=== TEST 3: RDP banner (X.224 Connection Request) ==="
try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.ReceiveTimeout = 3000
    $tcp.Connect($target, 3389)
    Log "  Baglanti kuruldu: $target`:3389"

    # X.224 Connection Request with RDP Negotiation Request
    # TPKT header + COTP header + RDP Negotiation Request
    $rdp = @(
        0x03,0x00,0x00,0x13,         # TPKT: version 3, length 19
        0x0e,0xe0,                   # COTP: length, PDU type
        0x00,0x00,0x00,0x00,0x00,    # DstRef, SrcRef, ClassOpt
        0x01,0x00,0x08,0x00,         # RDP_NEG_REQ type, flags, length
        0x03,0x00,0x00,0x00          # requestedProtocols: SSL + HYBRID + HYBRID_EX
    )
    $bytes = [byte[]]$rdp
    $stream = $tcp.GetStream()
    $stream.Write($bytes, 0, $bytes.Length)
    Start-Sleep -Milliseconds 500
    $buf = New-Object byte[] 256
    $n = $stream.Read($buf, 0, $buf.Length)
    Log "  RDP cevabi alindi: $n byte"
    if ($n -ge 19) {
        $negType = $buf[11]
        $selectedProto = [BitConverter]::ToUInt32($buf, 15)
        Log "  Response type: 0x$($negType.ToString('x2'))  (0x02=RDP_NEG_RSP, 0x03=RDP_NEG_FAILURE)"
        Log "  Secilen protokol: 0x$($selectedProto.ToString('x8'))  (0=plain RDP, 1=SSL, 2=CredSSP/NLA)"
        if ($selectedProto -eq 0) {
            Log "  -> ZAFIYET: RDP NLA KAPALI! Kimlik dogrulamasiz RDP acik, brute force cok kolay."
        } elseif ($selectedProto -eq 1) {
            Log "  -> SSL kullaniliyor ama NLA (Network Level Auth) yok. Hala brute force a aciktir."
        } else {
            Log "  -> NLA aktif. Pre-auth RCE'leri (BlueKeep gibi) buradan kolay degil."
        }
        $hexdump = ($buf[0..$([Math]::Min(31,$n-1))] | ForEach-Object { $_.ToString('x2') }) -join ' '
        Log "  Ilk byte hex: $hexdump"
    }
    $tcp.Close()
} catch {
    Log "  RDP hata: $($_.Exception.Message)"
}

Log ""
Log "=== TEST 4: NetBIOS name query (udp 137) ==="
try {
    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.Client.ReceiveTimeout = 3000
    # NetBIOS node status request (NBSTAT)
    $nbreq = @(
        0xab,0xcd, 0x00,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
        0x20, 0x43,0x4b,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,
        0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,
        0x00, 0x00,0x21, 0x00,0x01
    )
    $endpoint = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($target)), 137
    $udp.Send([byte[]]$nbreq, $nbreq.Length, $endpoint) | Out-Null
    $remote = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Any), 0
    $resp = $udp.Receive([ref]$remote)
    Log "  NBSTAT cevabi: $($resp.Length) byte from $($remote.Address)"
    if ($resp.Length -gt 56) {
        $numNames = $resp[56]
        Log "  Name sayisi: $numNames"
        $off = 57
        for ($i=0; $i -lt [Math]::Min($numNames,10); $i++) {
            $nameBytes = $resp[$off..($off+14)]
            $name = ([System.Text.Encoding]::ASCII.GetString($nameBytes)).TrimEnd()
            $suffix = $resp[$off+15]
            $flags = [BitConverter]::ToUInt16($resp, $off+16)
            Log ("    [{0:x2}] {1}  flags=0x{2:x4}" -f $suffix, $name, $flags)
            $off += 18
        }
    }
    $udp.Close()
} catch {
    Log "  NBSTAT hata: $($_.Exception.Message)"
}

Log ""
Log "--- Temizlik ---"
Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -eq $staticIp } |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Set-NetIPInterface -InterfaceIndex $ifIndex -Dhcp Enabled -ErrorAction SilentlyContinue
Log "Temizlik bitti"
Log "=== BITTI ==="
