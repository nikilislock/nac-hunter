"""
NAC deep probe: CDP/LLDP leak, IPv6 RA/SLAAC, SMB enum.
Admin lazim.
"""
import time, subprocess, pathlib
from scapy.all import (
    conf, get_if_list, get_if_hwaddr, sniff, Ether, Raw
)
from scapy.layers.inet6 import IPv6, ICMPv6ND_RA, ICMPv6ND_RS

# ── Configure these for your network ──
TARGET_MAC = None  # Set to your adapter MAC, or None for auto-detect

LOG = pathlib.Path(__file__).with_name("deep_probe.log")

def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(line + "\n")

LOG.write_text(f"=== DEEP PROBE {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n", encoding="utf-8")

target_iface = None
for ifname in get_if_list():
    try:
        m = get_if_hwaddr(ifname).lower().replace("-",":")
        if TARGET_MAC and m == TARGET_MAC.lower():
            target_iface = ifname; break
        if not TARGET_MAC and "ethernet" in ifname.lower():
            target_iface = ifname; break
    except Exception:
        pass

if not target_iface:
    target_iface = conf.iface

conf.iface = target_iface
log(f"Interface: {target_iface}")

# --- TEST A: CDP/LLDP listener (60 sn, bu paketler her 30-60 sn'de bir gelir) ---
log("")
log("=== A: CDP/LLDP dinleme (60 sn, switch marka/model/firmware/VLAN leak testi) ===")

def is_cdp(p):
    # CDP: dst MAC 01:00:0c:cc:cc:cc, SNAP header ile
    return p.haslayer(Ether) and p[Ether].dst.lower() == "01:00:0c:cc:cc:cc"

def is_lldp(p):
    # LLDP: ethertype 0x88cc, dst MAC 01:80:c2:00:00:0e (nearest bridge)
    return p.haslayer(Ether) and p[Ether].type == 0x88cc

def is_dtp(p):
    # DTP: Cisco Dynamic Trunking Protocol
    return p.haslayer(Ether) and p[Ether].dst.lower() == "01:00:0c:cc:cc:cc" and p.haslayer(Raw) and b"\x00\x00\x00\x01" in bytes(p[Raw])[:4]

packets = sniff(iface=target_iface, timeout=60, store=True,
                lfilter=lambda p: is_cdp(p) or is_lldp(p) or (p.haslayer(Ether) and p[Ether].type == 0x88cc))

cdp_pkts = [p for p in packets if is_cdp(p)]
lldp_pkts = [p for p in packets if is_lldp(p)]

log(f"  CDP paket sayisi: {len(cdp_pkts)}")
log(f"  LLDP paket sayisi: {len(lldp_pkts)}")

def extract_strings(raw_bytes, min_len=4):
    out, cur = [], bytearray()
    for b in raw_bytes:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append(cur.decode('ascii', 'ignore'))
            cur = bytearray()
    if len(cur) >= min_len:
        out.append(cur.decode('ascii', 'ignore'))
    return out

if cdp_pkts:
    log("  CDP icerigi (ilk paket ASCII stringler):")
    for s in extract_strings(bytes(cdp_pkts[0])):
        log(f"    -> {s}")
if lldp_pkts:
    log("  LLDP icerigi (ilk paket ASCII stringler):")
    for s in extract_strings(bytes(lldp_pkts[0])):
        log(f"    -> {s}")

if not cdp_pkts and not lldp_pkts:
    log("  SONUC: CDP/LLDP leak yok. IYI.")
else:
    log("  SONUC: SWITCH BILGISI SIZIYOR. Pre-auth'ta kapatilmali.")

# --- TEST B: IPv6 Router Advertisement ---
log("")
log("=== B: IPv6 Router Advertisement dinleme (30 sn) ===")
log("  Klasik NAC bypass: IPv4'u koruyorsun ama IPv6 acik ise SLAAC ile global IP alabilirim.")

ra_pkts = sniff(iface=target_iface, timeout=30, store=True,
                lfilter=lambda p: p.haslayer(ICMPv6ND_RA))

log(f"  RA paket sayisi: {len(ra_pkts)}")
if ra_pkts:
    for p in ra_pkts[:3]:
        src_mac = p[Ether].src if p.haslayer(Ether) else "?"
        src_ip = p[IPv6].src if p.haslayer(IPv6) else "?"
        log(f"    RA from mac={src_mac}  ipv6={src_ip}")
    log("  SONUC: IPv6 ROUTER var! SLAAC ile IPv6 adresimiz olabilir -> IPv4 NAC tamamen BYPASS.")
else:
    log("  SONUC: RA goremedim. Ya IPv6 kapali, ya da Windows kendi kendine 30sn icinde RA cikarmiyor.")

# Simdi Ethernet'e Windows'un IPv6'sina bakalim
log("")
log("  Suanda ethernet uzerindeki IPv6 adresleri:")
try:
    r = subprocess.run(["powershell", "-NoProfile", "-Command",
                        "Get-NetIPAddress -InterfaceIndex 20 -AddressFamily IPv6 | Format-Table IPAddress,AddressState,Type -AutoSize"],
                       capture_output=True, text=True, timeout=10)
    for line in r.stdout.splitlines():
        if line.strip():
            log(f"    {line}")
except Exception as e:
    log(f"  hata: {e}")

log("")
log(f"=== BITTI === Log: {LOG}")
