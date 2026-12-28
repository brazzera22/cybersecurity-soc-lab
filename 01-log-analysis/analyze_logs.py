import re
import csv
import json
from collections import Counter

LOG_FILE = "01-log-analysis/sample_auth.log"
CSV_REPORT = "01-log-analysis/brute_force_alerts.csv"
JSON_REPORT = "01-log-analysis/summary_report.json"
BRUTE_FORCE_THRESHOLD = 5

FAILED_PATTERN = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_PATTERN = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

def analyze_auth_log():
    failed_ips = Counter()
    failed_users = Counter()
    accepted_count = 0
    total_lines = 0

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            total_lines += 1
            fail_match = FAILED_PATTERN.search(line)
            if fail_match:
                failed_ips[fail_match.group("ip")] += 1
                failed_users[fail_match.group("user")] += 1
                continue

            if ACCEPTED_PATTERN.search(line):
                accepted_count += 1

    alerts = []
    for ip, count in failed_ips.most_common():
        if count >= BRUTE_FORCE_THRESHOLD:
            severity = "HIGH" if count >= 15 else "MEDIUM"
            alerts.append({
                "source_ip": ip,
                "failed_attempts": count,
                "alert_type": "SSH Brute Force",
                "severity": severity,
                "recommended_action": f"Block {ip} via UFW/iptables"
            })

    # Simpan alert ke CSV
    with open(CSV_REPORT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["source_ip", "failed_attempts", "alert_type", "severity", "recommended_action"]
        )
        writer.writeheader()
        writer.writerows(alerts)

    # Simpan ringkasan ke JSON
    summary = {
        "total_log_lines": total_lines,
        "accepted_logins": accepted_count,
        "total_failed_logins": sum(failed_ips.values()),
        "unique_failed_ips": len(failed_ips),
        "brute_force_alerts_count": len(alerts),
        "top_targeted_users": dict(failed_users.most_common(5)),
        "alerts": alerts
    }
    with open(JSON_REPORT, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("=== RINGKASAN ANALISIS LOG SSH ===")
    print(f"Total baris log      : {total_lines}")
    print(f"Login berhasil       : {accepted_count}")
    print(f"Login gagal          : {sum(failed_ips.values())}")
    print(f"Alert Brute Force    : {len(alerts)} IP terdeteksi\n")

    print("--- DAFTAR ALERT ---")
    for a in alerts:
        print(f"[{a['severity']}] {a['source_ip']} -> {a['failed_attempts']} percobaan gagal | {a['recommended_action']}")

    print(f"\n[+] Laporan disimpan ke {CSV_REPORT} dan {JSON_REPORT}")

if __name__ == "__main__":
    analyze_auth_log()