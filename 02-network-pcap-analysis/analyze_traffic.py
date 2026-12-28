import csv
from collections import defaultdict

INPUT_FILE = "02-network-pcap-analysis/network_capture.csv"
SUSPICIOUS_PORTS = {4444, 5555, 6667, 1337}
EXFIL_THRESHOLD_BYTES = 10_000_000  # 10 MB

def analyze_traffic():
    syn_ports_by_src = defaultdict(set)
    c2_events = []
    exfil_events = []
    total_packets = 0

    with open(INPUT_FILE, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            total_packets += 1
            src = row["src_ip"]
            dst = row["dst_ip"]
            port = int(row["dst_port"])
            size = int(row["bytes"])
            info = row["info"]

            if "[SYN]" in info:
                syn_ports_by_src[src].add((dst, port))

            if port in SUSPICIOUS_PORTS:
                c2_events.append((row["timestamp"], src, dst, port, size))

            if size >= EXFIL_THRESHOLD_BYTES:
                exfil_events.append((row["timestamp"], src, dst, port, size / (1024 * 1024)))

    print("=== LAPORAN ANALISIS TRAFIK JARINGAN ===")
    print(f"Total paket dianalisis : {total_packets}\n")

    print("--- [1] DETEKSI PORT SCANNING ---")
    for src, targets in syn_ports_by_src.items():
        if len(targets) >= 5:
            print(f"[HIGH] Sumber: {src} memindai {len(targets)} port unik!")

    print("\n--- [2] DETEKSI PORT MENCURIGAKAN (C2 / REVERSE SHELL) ---")
    if c2_events:
        first = c2_events[0]
        print(f"[CRITICAL] {len(c2_events)} koneksi terdeteksi dari {first[1]} -> {first[2]}:{first[3]}")

    print("\n--- [3] DETEKSI POTENSI DATA EXFILTRATION ---")
    for ts, src, dst, port, mb in exfil_events:
        print(f"[HIGH] [{ts}] {src} -> {dst}:{port} | Volume: {mb:.2f} MB")

if __name__ == "__main__":
    analyze_traffic()