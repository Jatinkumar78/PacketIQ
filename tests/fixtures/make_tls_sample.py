"""Generate a REAL TLS session as a pcap + NSS keylog, fully in-memory.

No sockets, no network, no capture device: the TLS handshake runs through
ssl.MemoryBIO, so every ciphertext byte passes through our hands and is reframed
as TCP/IP with scapy. The crypto and the keylog secrets are genuine, so tshark
can decrypt the result for real.
"""
import ssl
import sys

from scapy.all import IP, TCP, Raw, wrpcap

CERT, KEY, KEYLOG, PCAP = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
sctx.load_cert_chain(CERT, KEY)
cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
cctx.check_hostname = False
cctx.verify_mode = ssl.CERT_NONE
cctx.keylog_filename = KEYLOG  # the client writes CLIENT_RANDOM / TRAFFIC secrets

s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
sobj = sctx.wrap_bio(s_in, s_out, server_side=True)
cobj = cctx.wrap_bio(c_in, c_out, server_hostname="example.test")

# Recorded wire bytes, in order, per direction.
c2s: list[bytes] = []
s2c: list[bytes] = []


def pump() -> None:
    d = c_out.read()
    if d:
        c2s.append(d)
        s_in.write(d)
    d = s_out.read()
    if d:
        s2c.append(d)
        c_in.write(d)


def hs(obj) -> bool:
    try:
        obj.do_handshake()
        return True
    except ssl.SSLWantReadError:
        return False


cd = sd = False
for _ in range(40):
    cd = hs(cobj)
    pump()
    sd = hs(sobj)
    pump()
    if cd and sd:
        break
assert cd and sd, "handshake did not complete"

cobj.write(b"GET /secret HTTP/1.1\r\nHost: example.test\r\nUser-Agent: packetiq-test\r\n\r\n")
pump()
assert sobj.read(4096).startswith(b"GET /secret")
body = b"flag{tls_decrypt_works}"
sobj.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s"
           % (len(body), body))
pump()
resp = cobj.read(4096)
assert body in resp, resp

# ---- frame the recorded bytes as a TCP stream scapy can write to a pcap ----
CLIENT, SERVER, CPORT, SPORT = "10.0.0.2", "10.0.0.9", 51000, 443
cseq, sseq = 1, 1
pkts = []
# handshake: SYN / SYN-ACK / ACK
pkts.append(IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="S", seq=cseq))
cseq += 1
pkts.append(IP(src=SERVER, dst=CLIENT) / TCP(sport=SPORT, dport=CPORT, flags="SA", seq=sseq, ack=cseq))
sseq += 1
pkts.append(IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="A", seq=cseq, ack=sseq))

# Interleave the two directions roughly in capture order: drain c2s then s2c
# alternately so the handshake records arrive before application data.
from itertools import zip_longest  # noqa: E402

for cchunk, schunk in zip_longest(c2s, s2c):
    if cchunk:
        pkts.append(IP(src=CLIENT, dst=SERVER)
                    / TCP(sport=CPORT, dport=SPORT, flags="PA", seq=cseq, ack=sseq) / Raw(cchunk))
        cseq += len(cchunk)
    if schunk:
        pkts.append(IP(src=SERVER, dst=CLIENT)
                    / TCP(sport=SPORT, dport=CPORT, flags="PA", seq=sseq, ack=cseq) / Raw(schunk))
        sseq += len(schunk)

wrpcap(PCAP, pkts)
print("wrote", PCAP, "packets:", len(pkts), "| c2s chunks:", len(c2s), "s2c:", len(s2c))
print("keylog lines:", sum(1 for _ in open(KEYLOG)))
