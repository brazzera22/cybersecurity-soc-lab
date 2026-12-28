import csv
import random
from datetime import datetime, timedelta

OUTPUT_FILE = "02-network-pcap-analysis/network_capture.csv"

def generate_network_data():
    base_time = datetime(2026, 12, 28, 10, 0, 0)
    rows = []

    # 1. Trafik Normal (HTTP, HTTPS, DNS)
    normal_dest = [
        ("142.250.190.46", 443, "TLSv1.3", "Application Data"),
        ("8.8.8.8", 53, "DNS", "Standard query A google.com"),
        ("104.21.45.12", 443, "TLSv1.3", "Client Hello"),
        ("192.168.1.1", 53, "DNS", "Standard query response")
    ]
    for i in range(40):
        ts = (base_time + timedelta(seconds=i * 15)).strftime("%Y-%m-%d %H:%M:%S")
        dst_ip, dst_port, proto, info = random.choice(normal_dest)
        src_ip = f"192.168.1.{random.randint(10, 15)}"
        bytes_sent = random.randint(120, 1500)
        rows.append([ts, src_ip, dst_ip, dst_port, proto, bytes_sent, info])

    # 2. Anomali 1: Port Scanning (TCP SYN Scan ke banyak port)
    scanner_ip = "192.168.1.99"
    target_ip = "192.168.1.10"
    scan_ports = [21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 8080]
    for idx, port in enumerate(scan_ports):
        ts = (base_time + timedelta(seconds=120 + idx * 2)).strftime("%Y-%m-%d %H:%M:%S")
        rows.append([ts, scanner_ip, target_ip, port, "TCP", 60, "[SYN] Seq=0 Win=1024"])

    # 3. Anomali 2: Indikasi C2 / Reverse Shell (Port 4444)
    for idx in range(5):
        ts = (base_time + timedelta(seconds=300 + idx * 10)).strftime("%Y-%m-%d %H:%M:%S")
        rows.append([ts, "192.168.1.12", "185.199.108.15", 4444, "TCP", random.randint(800, 3200), "PSH, ACK Suspicious Payload"])

    # 4. Anomali 3: Potential Data Exfiltration (Transfer keluar sangat besar)
    ts = (base_time + timedelta(seconds=420)).strftime("%Y-%m-%d %H:%M:%S")
    rows.append([ts, "192.168.1.12", "91.198.174.192", 443, "TLSv1.2", 52428800, "Large Outbound Transfer (50MB)"])

    rows.sort(key=lambda x: x[0])

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "bytes", "info"])
        writer.writerows(rows)

    print(f"[+] Berhasil membuat {len(rows)} baris rekaman paket jaringan di {OUTPUT_FILE}")

if __name__ == "__main__":
    generate_network_data()