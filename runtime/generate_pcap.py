#!/usr/bin/env python3
"""
generate_pcap.py - Sinh PCAP 2 chiều: Benign + Attack
Tối ưu để khớp top20 features của model CIC-IDS2017
Top20: Avg Bwd Segment Size, Bwd Packet Length Std, Packet Length Std,
       Bwd Packet Length Mean, Total Length of Bwd Packets, Destination Port,
       Total Length of Fwd Packets, Average Packet Size, Bwd Packet Length Max,
       Fwd Packet Length Max, Packet Length Mean, Total Fwd Packets,
       Max Packet Length, Init_Win_bytes_backward, Flow IAT Std,
       Fwd Header Length, Fwd IAT Std, Init_Win_bytes_forward,
       Bwd Header Length, Avg Fwd Segment Size
"""
from scapy.all import *
import random, os, sys, time
from datetime import datetime

OUTPUT_DIR = "/mnt/c/Suricata/pcap"
os.makedirs(OUTPUT_DIR, exist_ok=True)

def rip():
    return f"192.168.{random.randint(1,5)}.{random.randint(2,200)}"

def rport():
    return random.randint(1024, 65535)

def tcp_flow_realistic(
    src, dst, sport, dport,
    fwd_payloads,       # list of bytes (forward packets)
    bwd_payloads,       # list of bytes (backward packets)
    win_fwd=65535,      # Init_Win_bytes_forward
    win_bwd=65535,      # Init_Win_bytes_backward
):
    """
    Tạo TCP flow 2 chiều với payload list + window size tuỳ chỉnh.
    fwd_payloads / bwd_payloads: list các payload bytes mỗi packet.
    """
    pkts = []
    seq_c = random.randint(1000, 999999)
    seq_s = random.randint(1000, 999999)

    # Handshake
    pkts.append(Ether()/IP(src=src,dst=dst)/TCP(sport=sport,dport=dport,flags="S",seq=seq_c,window=win_fwd))
    pkts.append(Ether()/IP(src=dst,dst=src)/TCP(sport=dport,dport=sport,flags="SA",seq=seq_s,ack=seq_c+1,window=win_bwd))
    pkts.append(Ether()/IP(src=src,dst=dst)/TCP(sport=sport,dport=dport,flags="A",seq=seq_c+1,ack=seq_s+1,window=win_fwd))

    # Interleave fwd/bwd
    max_ex = max(len(fwd_payloads), len(bwd_payloads))
    for i in range(max_ex):
        if i < len(fwd_payloads) and fwd_payloads[i]:
            pl = fwd_payloads[i]
            pkts.append(Ether()/IP(src=src,dst=dst)/TCP(sport=sport,dport=dport,flags="PA",seq=seq_c+1,ack=seq_s+1,window=win_fwd)/Raw(load=pl))
            seq_c += len(pl)
        if i < len(bwd_payloads) and bwd_payloads[i]:
            pl = bwd_payloads[i]
            pkts.append(Ether()/IP(src=dst,dst=src)/TCP(sport=dport,dport=sport,flags="PA",seq=seq_s+1,ack=seq_c+1,window=win_bwd)/Raw(load=pl))
            seq_s += len(pl)

    # FIN
    pkts.append(Ether()/IP(src=src,dst=dst)/TCP(sport=sport,dport=dport,flags="FA",seq=seq_c+2,window=win_fwd))
    pkts.append(Ether()/IP(src=dst,dst=src)/TCP(sport=dport,dport=sport,flags="FA",seq=seq_s+2,ack=seq_c+3,window=win_bwd))
    return pkts

# ─── BENIGN ───────────────────────────────────────────────────

def gen_http_benign(n=30):
    pkts = []
    servers = ["93.184.216.34","142.250.80.46","151.101.1.140"]
    paths = [b"/", b"/index.html", b"/api/data", b"/images/logo.png", b"/favicon.ico"]
    for _ in range(n):
        src = rip(); dst = random.choice(servers); sport = rport()
        path = random.choice(paths)
        fwd = [b"GET " + path + b" HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"]
        body = os.urandom(random.randint(200, 2000))
        bwd = [b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body]
        pkts += tcp_flow_realistic(src, dst, sport, 80, fwd, bwd, win_fwd=65535, win_bwd=65535)
    return pkts

def gen_https_benign(n=20):
    pkts = []
    servers = ["93.184.216.34","142.250.80.46","172.217.14.78"]
    for _ in range(n):
        src = rip(); dst = random.choice(servers); sport = rport()
        # TLS ClientHello-like payload
        fwd = [os.urandom(random.randint(100, 300))]
        bwd = [os.urandom(random.randint(500, 3000))]
        pkts += tcp_flow_realistic(src, dst, sport, 443, fwd, bwd, win_fwd=65535, win_bwd=65535)
    return pkts

def gen_ssh_benign(n=15):
    pkts = []
    for _ in range(n):
        src = rip(); sport = rport()
        # SSH session: nhiều packet qua lại, size trung bình
        fwd = [b"SSH-2.0-OpenSSH_8.9\r\n"] + [os.urandom(random.randint(80,200)) for _ in range(random.randint(3,6))]
        bwd = [b"SSH-2.0-OpenSSH_7.4\r\n"] + [os.urandom(random.randint(80,200)) for _ in range(random.randint(3,6))]
        pkts += tcp_flow_realistic(src, "192.168.1.200", sport, 22, fwd, bwd, win_fwd=32768, win_bwd=32768)
    return pkts

def gen_dns_benign(n=20):
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    domains = [b"google.com", b"facebook.com", b"youtube.com", b"github.com"]
    pkts = []
    for _ in range(n):
        src = rip(); sport = rport()
        qname = random.choice(domains)
        pkts.append(Ether()/IP(src=src,dst="8.8.8.8")/UDP(sport=sport,dport=53)/DNS(rd=1,qd=DNSQR(qname=qname)))
        pkts.append(Ether()/IP(src="8.8.8.8",dst=src)/UDP(sport=53,dport=sport)/DNS(qr=1,aa=1,rd=1,ra=1,qd=DNSQR(qname=qname),an=DNSRR(rrname=qname,ttl=300,rdata="142.250.80.46")))
    return pkts

# ─── ATTACK ───────────────────────────────────────────────────

def gen_portscan(n=120):
    """
    PortScan — SYN scan
    Đặc trưng: Destination Port liên tục tăng, packet rất nhỏ (chỉ SYN),
    Bwd packet nhỏ (RST/RST-ACK), Flow IAT Std thấp (đều đặn),
    Total Fwd Packets nhỏ (1 per flow), Init_Win_bytes_forward nhỏ (1024)
    """
    pkts = []
    attacker = f"10.0.{random.randint(0,5)}.{random.randint(2,50)}"
    target = "192.168.1.100"
    for port in range(20, 20+n):
        sport = rport()
        # SYN với window nhỏ — đặc trưng scan
        pkts.append(Ether()/IP(src=attacker,dst=target)/TCP(sport=sport,dport=port,flags="S",seq=random.randint(1000,99999),window=1024))
        # RST-ACK — port closed
        pkts.append(Ether()/IP(src=target,dst=attacker)/TCP(sport=port,dport=sport,flags="RA",window=0))
    return pkts

def gen_dos_hulk(n=200):
    """
    DoS Hulk — HTTP GET flood đến port 80
    Đặc trưng: rất nhiều flows ngắn đến port 80, src port random,
    packet size nhỏ đều (request nhỏ), response lớn hơn,
    Fwd Packet Length nhỏ ~200-400B, Bwd lớn hơn,
    Init_Win_bytes_forward=65535, Flow IAT Std thấp
    """
    pkts = []
    attacker = f"10.0.{random.randint(0,5)}.{random.randint(2,50)}"
    target = "192.168.1.100"
    hulk_paths = [
        b"/?dMSs=KIlVF8I4LHIOH",
        b"/?lBOD=hkWBvkzFRYSmn",
        b"/?uCCd=nXKMOqVyPJqlK",
        b"/?pFgK=BorhtxoHEFWvW",
    ]
    ua_list = [
        b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        b"Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/89.0",
        b"Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)",
    ]
    for _ in range(n):
        sport = rport()
        path = random.choice(hulk_paths)
        ua = random.choice(ua_list)
        req = b"GET " + path + b" HTTP/1.1\r\nHost: " + target.encode() + b"\r\nUser-Agent: " + ua + b"\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\n\r\n"
        # Response nhỏ (server bị quá tải)
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        fwd = [req]
        bwd = [resp]
        pkts += tcp_flow_realistic(attacker, target, sport, 80, fwd, bwd, win_fwd=65535, win_bwd=8192)
    return pkts

def gen_dos_slowhttptest(n=50):
    """
    DoS Slowhttptest — giữ kết nối HTTP lâu bằng cách gửi header chậm
    Đặc trưng: ít packets nhưng kết nối dài, IAT Std cao,
    Fwd packet rất nhỏ (~20-50B mỗi lần), Bwd gần như không có,
    Init_Win_bytes_forward=65535, Total Fwd Packets nhiều nhưng nhỏ
    """
    pkts = []
    attacker = f"10.0.{random.randint(0,5)}.{random.randint(2,50)}"
    target = "192.168.1.100"
    for _ in range(n):
        sport = rport()
        # Gửi header từng dòng nhỏ — nhiều packets nhỏ
        n_header_parts = random.randint(8, 20)
        fwd = [b"GET / HTTP/1.1\r\n"]
        for i in range(n_header_parts):
            # Mỗi lần gửi 1 header nhỏ
            fwd.append(f"X-{i}: {random.randint(1000,9999)}\r\n".encode())
        bwd = []  # Server không response vì chờ header đầy đủ
        pkts += tcp_flow_realistic(attacker, target, sport, 80, fwd, bwd, win_fwd=65535, win_bwd=0)
    return pkts

def gen_dos_slowloris(n=50):
    """
    DoS Slowloris — giữ kết nối bằng cách gửi partial request
    Đặc trưng: kết nối dài, ít data, Bwd packets gần 0,
    Fwd packet rất nhỏ, nhiều flows cùng lúc đến port 80
    """
    pkts = []
    attacker = f"10.0.{random.randint(0,5)}.{random.randint(2,50)}"
    target = "192.168.1.100"
    for _ in range(n):
        sport = rport()
        n_keepalive = random.randint(5, 15)
        fwd = [b"GET / HTTP/1.1\r\n"]
        for _ in range(n_keepalive):
            fwd.append(b"X-a: b\r\n")  # Không bao giờ gửi \r\n\r\n kết thúc
        bwd = []
        pkts += tcp_flow_realistic(attacker, target, sport, 80, fwd, bwd, win_fwd=65535, win_bwd=0)
    return pkts

def gen_dos_goldeneye(n=60):
    """
    DoS GoldenEye — HTTP keep-alive flood
    Đặc trưng: dst port 80/443, nhiều GET liên tiếp trong 1 connection,
    Fwd packet trung bình ~300-600B, Bwd packet ~500-2000B,
    Init_Win_bytes = 65535
    """
    pkts = []
    attacker = f"10.0.{random.randint(0,5)}.{random.randint(2,50)}"
    target = "192.168.1.100"
    dport = random.choice([80, 443, 8080])
    ua_list = [b"Mozilla/5.0", b"curl/7.68.0", b"python-requests/2.25"]
    for _ in range(n):
        sport = rport()
        ua = random.choice(ua_list)
        n_req = random.randint(3, 8)
        fwd = []
        bwd = []
        for _ in range(n_req):
            req = b"GET /?r=" + os.urandom(4).hex().encode() + b" HTTP/1.1\r\nHost: target\r\nUser-Agent: " + ua + b"\r\nConnection: keep-alive\r\n\r\n"
            resp_body = os.urandom(random.randint(100, 800))
            resp = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(resp_body)).encode() + b"\r\n\r\n" + resp_body
            fwd.append(req)
            bwd.append(resp)
        pkts += tcp_flow_realistic(attacker, target, sport, dport, fwd, bwd, win_fwd=65535, win_bwd=65535)
    return pkts

def gen_ftp_bruteforce(n=60):
    """
    FTP-Patator — brute force đến port 21
    Đặc trưng: dst port 21, nhiều flows ngắn,
    Fwd packet ~30-80B (USER+PASS), Bwd ~20-30B (530 error),
    Fwd/Bwd packet size ổn định (Std thấp), Init_Win=65535
    """
    pkts = []
    attacker = f"10.0.1.{random.randint(10,50)}"
    target = "192.168.1.100"
    users = [b"admin", b"root", b"ftp", b"user", b"test", b"guest"]
    passwords = [b"admin", b"123456", b"password", b"root", b"toor", b"letmein", b"qwerty", b"111111", b"abc123"]
    for _ in range(n):
        sport = rport()
        user = random.choice(users)
        pw = random.choice(passwords)
        fwd = [
            b"USER " + user + b"\r\n",
            b"PASS " + pw + b"\r\n",
        ]
        bwd = [
            b"220 FTP Server Ready\r\n331 Password required\r\n",
            b"530 Login incorrect.\r\n",
        ]
        pkts += tcp_flow_realistic(attacker, target, sport, 21, fwd, bwd, win_fwd=65535, win_bwd=65535)
    return pkts

def gen_ssh_bruteforce(n=60):
    """
    SSH-Patator — brute force đến port 22
    Đặc trưng: dst port 22, nhiều flows, packet size trung bình đều,
    Fwd ~50-100B, Bwd ~50-100B, Init_Win=32768-65535,
    Bwd Packet Length Std thấp (server response đều)
    """
    pkts = []
    attacker = f"10.0.2.{random.randint(10,50)}"
    target = "192.168.1.100"
    versions = [
        b"SSH-2.0-libssh_0.9.3\r\n",
        b"SSH-2.0-paramiko_2.7.1\r\n",
        b"SSH-2.0-OpenSSH_7.9\r\n",
    ]
    for _ in range(n):
        sport = rport()
        ver = random.choice(versions)
        # SSH auth attempt: banner exchange + auth packets
        fwd = [ver, os.urandom(random.randint(60,120)), os.urandom(random.randint(40,80))]
        bwd = [b"SSH-2.0-OpenSSH_7.4\r\n", os.urandom(random.randint(60,120)), os.urandom(random.randint(20,40))]
        pkts += tcp_flow_realistic(attacker, target, sport, 22, fwd, bwd, win_fwd=65535, win_bwd=32768)
    return pkts

def gen_ddos(n=200):
    """
    DDoS — nhiều src IP khác nhau flood 1 target
    Đặc trưng: src IP random (nhiều /8), dst cố định port 80,
    packet nhỏ (~100-500B), Bwd gần như 0,
    Total Fwd Packets lớn, Init_Win_bytes_forward=65535
    """
    pkts = []
    target = "192.168.1.100"
    for _ in range(n):
        src = f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        sport = rport()
        payload = os.urandom(random.randint(100, 500))
        fwd = [payload]
        bwd = []
        pkts += tcp_flow_realistic(src, target, sport, 80, fwd, bwd, win_fwd=65535, win_bwd=0)
    return pkts

def gen_web_attack(n=30):
    """
    Web Attack (SQL Injection, XSS, Brute Force)
    Đặc trưng: dst port 80, Fwd packet có payload HTTP dài hơn bình thường,
    Bwd thường là lỗi hoặc redirect
    """
    payloads_sqli = [
        b"GET /?id=1' OR '1'='1 HTTP/1.1\r\nHost: target.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
        b"GET /?id=1 UNION SELECT username,password FROM users-- HTTP/1.1\r\nHost: target.com\r\n\r\n",
        b"POST /login HTTP/1.1\r\nHost: target.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 35\r\n\r\nusername=admin'--&password=anything",
    ]
    payloads_xss = [
        b"GET /?search=<script>alert(document.cookie)</script> HTTP/1.1\r\nHost: target.com\r\n\r\n",
        b"GET /?q=<img src=x onerror=alert(1)> HTTP/1.1\r\nHost: target.com\r\n\r\n",
    ]
    payloads_bf = [
        b"POST /login HTTP/1.1\r\nHost: target.com\r\nContent-Length: 30\r\n\r\nusername=admin&password=admin",
        b"POST /login HTTP/1.1\r\nHost: target.com\r\nContent-Length: 32\r\n\r\nusername=admin&password=123456",
        b"POST /wp-login.php HTTP/1.1\r\nHost: target.com\r\nContent-Length: 40\r\n\r\nlog=admin&pwd=password&wp-submit=Log+In",
    ]
    all_payloads = payloads_sqli + payloads_xss + payloads_bf
    pkts = []
    attacker = f"10.0.3.{random.randint(10,50)}"
    target = "192.168.1.100"
    for _ in range(n):
        sport = rport()
        fwd = [random.choice(all_payloads)]
        bwd = [b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"]
        pkts += tcp_flow_realistic(attacker, target, sport, 80, fwd, bwd, win_fwd=65535, win_bwd=8192)
    return pkts

def gen_heartbleed(n=20):
    """
    Heartbleed — khai thác TLS heartbeat đến port 443
    Đặc trưng: dst port 443, Fwd packet nhỏ (~50B),
    Bwd packet lớn bất thường (~1000-16000B — data leak),
    Bwd Packet Length Max rất lớn
    """
    pkts = []
    attacker = f"10.0.5.{random.randint(10,50)}"
    target = "192.168.1.100"
    for _ in range(n):
        sport = rport()
        # TLS ClientHello
        client_hello = bytes.fromhex(
            "1603010055"  # TLS record
            "01000051"    # ClientHello
            "03030000" + os.urandom(28).hex()
        )
        # Heartbeat request nhỏ nhưng yêu cầu response lớn
        heartbeat_req = bytes([0x18, 0x03, 0x02, 0x00, 0x03, 0x01, 0x40, 0x00])
        fwd = [client_hello, heartbeat_req]
        # Server leak memory — response rất lớn
        leaked = os.urandom(random.randint(8000, 16000))
        bwd = [os.urandom(100), leaked]
        pkts += tcp_flow_realistic(attacker, target, sport, 443, fwd, bwd, win_fwd=65535, win_bwd=65535)
    return pkts

def gen_bot(n=30):
    """
    Bot — C&C communication
    Đặc trưng: port đa dạng (6667 IRC, 443, 80), flows dài,
    packet size đều đặn (Std thấp), qua lại đều,
    Init_Win=65535, Fwd và Bwd packet size tương đương
    """
    pkts = []
    c2_servers = ["185.220.101.1", "45.33.32.156", "198.199.70.12"]
    c2_ports = [6667, 443, 80, 8080, 4444]
    for _ in range(n):
        src = rip()
        sport = rport()
        dst = random.choice(c2_servers)
        dport = random.choice(c2_ports)
        n_exchanges = random.randint(5, 15)
        fwd = []
        bwd = []
        for _ in range(n_exchanges):
            # Bot gửi heartbeat/beacon đều đặn — size ổn định
            size = random.randint(60, 150)
            fwd.append(os.urandom(size))
            bwd.append(os.urandom(size + random.randint(-20, 50)))
        pkts += tcp_flow_realistic(src, dst, sport, dport, fwd, bwd, win_fwd=65535, win_bwd=65535)
    return pkts

# ─── MAIN ─────────────────────────────────────────────────────

def generate(filename=None, seed=None):
    if seed is None:
        seed = random.randint(0, 99999)
    random.seed(seed)

    all_pkts = []

    print("[*] Generating BENIGN traffic...")
    all_pkts += gen_http_benign(30)
    all_pkts += gen_https_benign(20)
    all_pkts += gen_ssh_benign(15)
    all_pkts += gen_dns_benign(20)

    print("[*] Generating ATTACK traffic...")
    all_pkts += gen_portscan(120)
    all_pkts += gen_dos_hulk(200)
    all_pkts += gen_dos_slowhttptest(50)
    all_pkts += gen_dos_slowloris(50)
    all_pkts += gen_dos_goldeneye(60)
    all_pkts += gen_ftp_bruteforce(60)
    all_pkts += gen_ssh_bruteforce(60)
    all_pkts += gen_ddos(200)
    all_pkts += gen_web_attack(30)
    all_pkts += gen_heartbleed(20)
    all_pkts += gen_bot(30)

    random.shuffle(all_pkts)

    if filename is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"traffic_{ts}.pcap"

    if os.path.isabs(filename):
        out = filename
    else:
        out = os.path.join(OUTPUT_DIR, filename)

    wrpcap(out, all_pkts)
    print(f"[+] Done! {len(all_pkts)} packets -> {out}")
    print(f"    Seed: {seed}")
    return out, {}

if __name__ == "__main__":
    fname = sys.argv[1] if len(sys.argv) > 1 else None
    generate(fname)
