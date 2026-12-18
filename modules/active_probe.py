"""
NAC active attack simulation.
Requires admin privileges (Npcap raw send).

Tests:
1. Passive sniff 15s
2. DHCP Discover x3
3. ARP scan target subnet
4. EAPOL-Start
"""

# ── Configure these for your network ──
TARGET_SUBNET = "192.168.1.0/24"
TARGET_MAC = None  # Set to match your Ethernet adapter MAC, or None for auto-detect
import sys
import time
import json
import pathlib
from collections import Counter

from scapy.all import (
    conf, get_if_list, get_if_hwaddr,
    Ether, ARP, IP, UDP, BOOTP, DHCP,
    srp, sniff, sendp, Raw
)

LOG = pathlib.Path(__file__).with_name("active_probe.log")
PCAP = pathlib.Path(__file__).with_name("active_probe.pcap")

def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(line + "\n")

LOG.write_text(f"=== ACTIVE PROBE {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n", encoding="utf-8")

# --- Find Ethernet interface ---
target_iface = None
for ifname in get_if_list():
    try:
        mac = get_if_hwaddr(ifname)
    except Exception:
        continue
    if TARGET_MAC and mac.lower().replace("-", ":") == TARGET_MAC.lower():
        target_iface = ifname
        break
    if not TARGET_MAC and "ethernet" in ifname.lower():
        target_iface = ifname
        break

if target_iface is None:
    target_iface = conf.iface
    log(f"WARNING: Using default interface: {target_iface}")
    log("Available interfaces:")
    for ifname in get_if_list():
        try:
            log(f"  {ifname}  mac={get_if_hwaddr(ifname)}")
        except Exception as e:
            log(f"  {ifname}  (mac error: {e})")
    log("Set TARGET_MAC in script to pick a specific adapter.")

conf.iface = target_iface
log(f"Hedef interface: {target_iface}")
log(f"MAC: {get_if_hwaddr(target_iface)}")

# --- TEST 1: Pasif sniff ---
log("")
log("=== TEST 1: Pasif sniff (15 sn, biz hic paket gondermiyoruz) ===")
captured = sniff(iface=target_iface, timeout=15, store=True)
log(f"Yakalanan paket sayisi: {len(captured)}")
proto_count = Counter()
for pkt in captured:
    layers = []
    cur = pkt
    while cur:
        layers.append(cur.__class__.__name__)
        cur = cur.payload if hasattr(cur, 'payload') and not isinstance(cur.payload, Raw) else None
    proto_count[" / ".join(layers[:3])] += 1
log("Protokol dagilimi:")
for proto, n in proto_count.most_common():
    log(f"  {n:4d} x {proto}")

# Unique source MAC'leri
src_macs = Counter(p[Ether].src for p in captured if p.haslayer(Ether))
log("Gorulen kaynak MAC'ler (icerideki cihazlar):")
for mac, n in src_macs.most_common():
    log(f"  {n:4d} paket <- {mac}")

# ARP paketleri: hangi IP'ler konusuyor
arp_speakers = set()
for p in captured:
    if p.haslayer(ARP):
        arp_speakers.add((p[ARP].psrc, p[ARP].hwsrc))
if arp_speakers:
    log("ARP ile IP ele veren cihazlar:")
    for ip, mac in sorted(arp_speakers):
        log(f"  {ip:16s}  {mac}")

captured.pcapng = False
try:
    from scapy.utils import wrpcap
    wrpcap(str(PCAP), captured)
    log(f"PCAP yazildi: {PCAP}")
except Exception as e:
    log(f"PCAP yazma hatasi: {e}")

# --- TEST 2: DHCP Discover ---
log("")
log("=== TEST 2: DHCP Discover x3 (switch pre-auth'ta DHCP gecirir mi?) ===")
my_mac = get_if_hwaddr(target_iface)
my_mac_bytes = bytes.fromhex(my_mac.replace(":", "").replace("-", ""))
dhcp_discover = (
    Ether(src=my_mac, dst="ff:ff:ff:ff:ff:ff") /
    IP(src="0.0.0.0", dst="255.255.255.255") /
    UDP(sport=68, dport=67) /
    BOOTP(chaddr=my_mac_bytes, xid=0x12345678) /
    DHCP(options=[("message-type", "discover"), "end"])
)

def dhcp_probe():
    ans, unans = srp(dhcp_discover, iface=target_iface, timeout=5, verbose=0, multi=True)
    return ans

all_offers = []
for i in range(3):
    log(f"  Discover #{i+1} gonderiliyor...")
    offers = dhcp_probe()
    log(f"    cevap sayisi: {len(offers)}")
    for snd, rcv in offers:
        offer_ip = rcv[BOOTP].yiaddr if rcv.haslayer(BOOTP) else "?"
        server = rcv[IP].src if rcv.haslayer(IP) else "?"
        log(f"    DHCP OFFER: IP={offer_ip} from server={server}")
        all_offers.append((offer_ip, server))
    time.sleep(1)

if not all_offers:
    log("  SONUC: Hic DHCP offer donmedi -> switch pre-auth'ta DHCP'yi BLOKLIYOR. IYI.")
else:
    log(f"  SONUC: {len(all_offers)} DHCP offer donda -> ZAFIYET! Switch pre-auth'ta DHCP geciriyor.")

# --- TEST 3: ARP scan target subnet ---
log("")
log(f"=== TEST 3: ARP scan {TARGET_SUBNET} ===")
arp_req = Ether(src=my_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=TARGET_SUBNET, hwsrc=my_mac)
ans, _ = srp(arp_req, iface=target_iface, timeout=5, verbose=0)
log(f"  ARP cevap sayisi: {len(ans)}")
for snd, rcv in ans:
    log(f"    HOST BULUNDU: {rcv[ARP].psrc:16s}  {rcv[ARP].hwsrc}")
if not ans:
    log("  SONUC: Hic ARP cevabi yok -> switch ARP broadcast'i bize forward etmiyor (dogrudan prob'a). IYI.")
else:
    log(f"  SONUC: {len(ans)} cihaz kesfedildi -> saldirgan tum subnet'i map edebilir.")

# --- TEST 4: EAPOL-Start ---
log("")
log("=== TEST 4: EAPOL-Start (switch'e 'ben supplicantim' sinyali) ===")
# EAPOL-Start: dst=01:80:c2:00:00:03 (PAE), type=0x888e, version=2, type=1 (start)
eapol_start = Ether(src=my_mac, dst="01:80:c2:00:00:03", type=0x888e) / Raw(load=b"\x02\x01\x00\x00")
try:
    sendp(eapol_start, iface=target_iface, count=3, inter=0.5, verbose=0)
    log("  3 adet EAPOL-Start gonderildi.")
    log("  Simdi 10 sn switch'ten EAP-Request cevabi dinleniyor...")
    ans = sniff(iface=target_iface, timeout=10,
                lfilter=lambda p: p.haslayer(Ether) and p[Ether].type == 0x888e)
    log(f"  EAPOL cevap paketi: {len(ans)}")
    for p in ans:
        log(f"    {p.summary()}")
    if not ans:
        log("  SONUC: Switch EAPOL-Start'a cevap vermedi. Port tamamen kapali olabilir, veya baska bir IPv4/IPv6 cevap bekliyor.")
    else:
        log("  SONUC: Switch 802.1X konusuyor, supplicant'a cevap veriyor. Normal.")
except Exception as e:
    log(f"  HATA: {e}")

log("")
log(f"=== BITTI === Full log: {LOG}")
log(f"PCAP:  {PCAP}")
