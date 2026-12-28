import random
from datetime import datetime, timedelta

OUTPUT_FILE = "01-log-analysis/sample_auth.log"

NORMAL_IPS = ["192.168.1.10", "192.168.1.15", "10.0.0.5"]
ATTACKER_IPS = ["45.134.26.91", "185.220.101.4", "103.145.12.77"]
USERS = ["brazzera", "admin", "root", "ubuntu", "test", "postgres"]

def generate_sample_logs():
    base_time = datetime(2026, 12, 28, 8, 0, 0)
    logs = []

    # Aktivitas normal (login berhasil)
    for i in range(15):
        ts = (base_time + timedelta(minutes=i * 12)).strftime("%b %d %H:%M:%S")
        ip = random.choice(NORMAL_IPS)
        port = random.randint(40000, 60000)
        logs.append(f"{ts} soc-lab sshd[10{i}]: Accepted password for brazzera from {ip} port {port} ssh2")

    # Simulasi serangan Brute Force SSH
    for attacker in ATTACKER_IPS:
        attempts = random.randint(8, 22)
        start_offset = random.randint(20, 120)
        for j in range(attempts):
            ts = (base_time + timedelta(minutes=start_offset, seconds=j * 5)).strftime("%b %d %H:%M:%S")
            user = random.choice(USERS)
            port = random.randint(35000, 65000)
            logs.append(f"{ts} soc-lab sshd[20{j}]: Failed password for invalid user {user} from {attacker} port {port} ssh2")

    # Gagal login sesekali (bukan brute force)
    ts = (base_time + timedelta(minutes=150)).strftime("%b %d %H:%M:%S")
    logs.append(f"{ts} soc-lab sshd[301]: Failed password for brazzera from 192.168.1.20 port 51234 ssh2")

    random.shuffle(logs)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(logs) + "\n")

    print(f"[+] Berhasil membuat {len(logs)} baris log simulasi di {OUTPUT_FILE}")

if __name__ == "__main__":
    generate_sample_logs()