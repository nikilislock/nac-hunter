"""
Son safe recon paketi: cihaz fingerprint + SNMP default community + name-resolution dinleme.
Hicbir exploit, hicbir giris denemesi yok. Sadece banner, SNMP sysDescr query (herkese acik oid),
ve pasif paket dinleme.
"""
import time, pathlib, subprocess, socket, ssl, re
from scapy.all import conf, get_if_list, get_if_hwaddr, sniff, Ether, IP, UDP

# ── Configure these for your network ──
MY_IP = "192.168.1.200"
TARGET_MAC = None  # Set to your adapter MAC, or None for auto-detect
IFACE_INDEX = 20   # Windows interface index (run Get-NetAdapter to find yours)

LOG = pathlib.Path(__file__).with_name("final_safe_recon.log")

def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(line + "\n")

LOG.write_text(f"=== FINAL SAFE RECON {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n", encoding="utf-8")

target_iface = None
my_mac = None
for ifname in get_if_list():
    try:
        m = get_if_hwaddr(ifname).lower().replace("-",":")
        if TARGET_MAC and m == TARGET_MAC.lower():
            target_iface = ifname; my_mac = m; break
        if not TARGET_MAC and "ethernet" in ifname.lower():
            target_iface = ifname; my_mac = m; break
    except Exception:
        pass
if not target_iface:
    target_iface = conf.iface
    my_mac = get_if_hwaddr(target_iface).lower().replace("-",":")
conf.iface = target_iface
log(f"Interface: {target_iface}")

r = subprocess.run(["powershell","-NoProfile","-Command",
    f"(Get-NetIPAddress -InterfaceIndex {IFACE_INDEX} -AddressFamily IPv4).IPAddress"],
    capture_output=True, text=True)
log(f"  Ethernet IPv4: {r.stdout.strip()}")

if MY_IP not in r.stdout:
    log("  Static IP not set, assigning...")
    subprocess.run(["powershell","-NoProfile","-Command",
        f"New-NetIPAddress -InterfaceIndex {IFACE_INDEX} -IPAddress {MY_IP} -PrefixLength 24 -ErrorAction SilentlyContinue"],
        capture_output=True, text=True)
    time.sleep(2)

# -----------------------------------------------------------------
# TEST A: HTTP device fingerprinting
# -----------------------------------------------------------------
log("")
log("=== A: HTTP device fingerprinting ===")

# Replace with hosts discovered via ARP scan that have web management ports open
http_targets = [
    ('192.168.1.1', 80), ('192.168.1.1', 443),
    ('192.168.1.2', 80),
    ('192.168.1.3', 80),
]

def http_fingerprint(host, port):
    try:
        if port == 443:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = socket.create_connection((host, port), timeout=3)
            sock = ctx.wrap_socket(raw, server_hostname=host)
        else:
            sock = socket.create_connection((host, port), timeout=3)
        sock.settimeout(3)
        sock.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode())
        data = b""
        while len(data) < 4096:
            try:
                chunk = sock.recv(1024)
                if not chunk: break
                data += chunk
            except socket.timeout:
                break
        sock.close()

        text = data.decode('latin-1', errors='replace')
        server_m = re.search(r"(?im)^Server:\s*(.+?)[\r\n]", text)
        title_m  = re.search(r"(?is)<title[^>]*>(.+?)</title>", text)
        realm_m  = re.search(r'(?im)WWW-Authenticate:\s*Basic realm="?([^"\r\n]+)"?', text)
        status_m = re.match(r"HTTP/[\d.]+ (\d+) ([^\r\n]+)", text)

        info = {}
        if status_m: info['status'] = f"{status_m.group(1)} {status_m.group(2).strip()}"
        if server_m: info['Server'] = server_m.group(1).strip()
        if title_m:  info['Title'] = re.sub(r'\s+',' ',title_m.group(1)).strip()[:80]
        if realm_m:  info['Realm'] = realm_m.group(1).strip()

        # Content-based device detection
        indicators = {
            'Cisco':    ['cisco','ios','catalyst','webui'],
            'Siemens':  ['siemens','simatic','s7-','scalance','plc'],
            'Schneider':['schneider','modicon','quantum','unity'],
            'Rockwell/Allen-Bradley': ['rockwell','allen-bradley','controllogix','compactlogix'],
            'Mitsubishi': ['melsec','mitsubishi'],
            'Omron':    ['omron','sysmac'],
            'MOXA':     ['moxa'],
            'Hirschmann':['hirschmann'],
            'Westermo': ['westermo'],
            'Printer':  ['hp laserjet','printer','xerox','epson','canon print'],
            'HMI':      ['hmi','proface','weintek','human machine'],
            'Phoenix':  ['phoenix contact'],
            'ABB':      ['abb '],
        }
        low = text.lower()
        detected = [k for k, kws in indicators.items() if any(k2 in low for k2 in kws)]
        if detected: info['DetectedVendor'] = ','.join(detected)
        return info, len(data)
    except Exception as e:
        return {'error': str(e)[:80]}, 0

for host, port in http_targets:
    info, length = http_fingerprint(host, port)
    proto = 'HTTPS' if port == 443 else 'HTTP'
    log(f"  [{host}:{port}] {proto} {length}B")
    for k, v in info.items():
        log(f"    {k}: {v}")

# -----------------------------------------------------------------
# TEST B: SNMP public/private community test
# -----------------------------------------------------------------
log("")
log("=== B: SNMP v2c default community (public, private) ===")
log("  Attacker'in bir numaralı recon aracı. OID: 1.3.6.1.2.1.1.1.0 (sysDescr) ve 1.3.6.1.2.1.1.5.0 (sysName)")

# SNMP GET packet olusturucu (raw) - ASN.1 BER encoded, cok minimal
def make_snmp_get(community, oid_parts):
    def encode_len(n):
        if n < 128: return bytes([n])
        s = []
        while n:
            s.insert(0, n & 0xff); n >>= 8
        return bytes([0x80 | len(s)]) + bytes(s)

    def encode_oid(parts):
        # Ilk iki node tek byte: 40*a+b
        first = 40*parts[0] + parts[1]
        body = bytes([first])
        for p in parts[2:]:
            if p < 128:
                body += bytes([p])
            else:
                enc = []
                while p:
                    enc.insert(0, (p & 0x7f) | 0x80)
                    p >>= 7
                enc[-1] &= 0x7f
                body += bytes(enc)
        return bytes([0x06]) + encode_len(len(body)) + body

    def seq(tag, payload):
        return bytes([tag]) + encode_len(len(payload)) + payload

    # VarBind: SEQ(oid, NULL)
    vb = seq(0x30, encode_oid(oid_parts) + bytes([0x05, 0x00]))
    # VarBindList
    vbl = seq(0x30, vb)
    # PDU: GetRequest (0xa0), reqid=0x01, errstat=0, erridx=0, varbinds
    pdu_body = bytes([0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]) + vbl
    pdu = seq(0xa0, pdu_body)
    # SNMPv2c: version (1 -> v2c), community, pdu
    body = bytes([0x02, 0x01, 0x01]) + seq(0x04, community.encode()) + pdu
    msg = seq(0x30, body)
    return msg

def parse_octetstring(data):
    # SNMP response'ta octet string (sysDescr) icindeki metni cikarma
    strs = []
    i = 0
    while i < len(data):
        if data[i] == 0x04:  # OCTET STRING
            if data[i+1] & 0x80:
                lenlen = data[i+1] & 0x7f
                length = int.from_bytes(data[i+2:i+2+lenlen], 'big')
                start = i+2+lenlen
            else:
                length = data[i+1]; start = i+2
            try:
                s = data[start:start+length].decode('utf-8', errors='replace')
                if s and all(0x20 <= ord(c) < 127 or c in '\r\n\t' for c in s) and len(s) > 1:
                    strs.append(s)
            except Exception:
                pass
            i = start + length
        else:
            i += 1
    return strs

# Replace with hosts discovered via ARP scan
snmp_targets = ['192.168.1.1','192.168.1.2','192.168.1.3']

findings = []
for host in snmp_targets:
    for community in ['public', 'private']:
        try:
            pkt = make_snmp_get(community, [1,3,6,1,2,1,1,1,0])  # sysDescr
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.5)
            s.sendto(pkt, (host, 161))
            resp, _ = s.recvfrom(4096)
            s.close()
            strs = parse_octetstring(resp)
            # Ilk octet string community, sonrakiler sysDescr vs
            if len(strs) >= 2:
                desc = strs[-1][:150]
                log(f"  [!] {host} SNMP community='{community}' CALISTI")
                log(f"      sysDescr: {desc}")
                findings.append((host, community, desc))
        except Exception:
            pass

if not findings:
    log("  SNMP public/private hic bir host'ta cevap vermedi. IYI.")
else:
    log(f"  🔴 TOPLAM {len(findings)} host default SNMP community ile sysDescr veriyor.")

# -----------------------------------------------------------------
# TEST C: LLMNR / NBT-NS / mDNS passive capture
# -----------------------------------------------------------------
log("")
log("=== C: LLMNR / NBT-NS / mDNS pasif dinleme (45 sn) ===")
log("  Amac: isim cozumleme trafigi var mi -> Responder saldirisi mumkun mu?")

def is_name_resolution(p):
    if not p.haslayer(UDP):
        return False
    udp = p[UDP]
    # LLMNR udp 5355, mDNS udp 5353, NBT-NS udp 137
    return udp.dport in (5355, 5353, 137) or udp.sport in (5355, 5353, 137)

captured = sniff(iface=target_iface, timeout=45, store=True, lfilter=is_name_resolution)
llmnr = [p for p in captured if (p.haslayer(UDP) and (p[UDP].dport == 5355 or p[UDP].sport == 5355))]
mdns  = [p for p in captured if (p.haslayer(UDP) and (p[UDP].dport == 5353 or p[UDP].sport == 5353))]
nbtns = [p for p in captured if (p.haslayer(UDP) and (p[UDP].dport == 137  or p[UDP].sport == 137))]
log(f"  LLMNR paket:   {len(llmnr)}")
log(f"  mDNS paket:    {len(mdns)}")
log(f"  NBT-NS paket:  {len(nbtns)}")

# Query edilen isimleri cikar
asked = set()
for p in captured:
    if not p.haslayer(UDP):
        continue
    raw = bytes(p[UDP].payload)
    # Basit DNS header skip + name parse (sadece ilk soru)
    try:
        # NBT-NS icin ilk soru ozel kodlanmis (half-ASCII), LLMNR/mDNS standart DNS adi
        if p[UDP].dport == 137 or p[UDP].sport == 137:
            # NBT-NS: ilk soru, 32 karakterlik encoded isim
            i = 12
            if i < len(raw):
                ln = raw[i]
                enc = raw[i+1:i+1+ln]
                # decode half-ASCII
                name = ""
                for j in range(0, len(enc), 2):
                    if j+1 < len(enc):
                        c = (((enc[j]-ord('A'))<<4) | (enc[j+1]-ord('A'))) & 0xff
                        if c == 0x20: break
                        name += chr(c) if 0x20 <= c < 127 else '.'
                if name: asked.add(f"NBT:{name.strip()}")
        else:
            # Standart DNS: skip header 12 byte, oku labels
            i = 12
            name_parts = []
            while i < len(raw) and raw[i] != 0:
                ln = raw[i]
                if ln > 63: break
                name_parts.append(raw[i+1:i+1+ln].decode('ascii','ignore'))
                i += 1 + ln
            if name_parts:
                proto = 'LLMNR' if (p[UDP].dport == 5355 or p[UDP].sport == 5355) else 'mDNS'
                asked.add(f"{proto}:{'.'.join(name_parts)}")
    except Exception:
        pass

if asked:
    log(f"  Sorulan isimler ({len(asked)}):")
    for n in sorted(asked):
        log(f"    {n}")
    log("  🔴 ZAFIYET: LLMNR/NBT-NS/mDNS trafigi sizlanabilir. Saldirgan Responder ile sahte")
    log("     cevap doner -> magdur NTLMv2 hash'i saldirgana yollar -> offline crack")
else:
    log("  Hic isim cozumleme trafigi gorulmedi. IYI veya trafik sadece sessiz.")

log("")
log(f"=== BITTI === Log: {LOG}")
