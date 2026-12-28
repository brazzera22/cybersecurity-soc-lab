import os
import json
import csv
import urllib.request
import urllib.parse
from datetime import datetime

ENV_FILE = os.path.join(os.path.dirname(__file__), ".env")
OUTPUT_CSV = os.path.join(os.path.dirname(__file__), "ip_reputation_report.csv")

def load_env(filepath):
    if not os.path.exists(filepath):
        return
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            os.environ.setdefault(key.strip(), val.strip())

def mock_check(ip):
    """Simulasi hasil AbuseIPDB jika API key belum diatur."""
    known_bad = {
        "103.145.12.77": (87, 42, "SG", "HIGH"),
        "45.134.26.91": (95, 118, "RU", "CRITICAL"),
        "185.220.101.4": (78, 64, "DE", "HIGH"),
    }
    if ip in known_bad:
        score, reports, country, risk = known_bad[ip]
    else:
        score, reports, country, risk = (0, 0, "ID", "LOW")
    return {
        "ip": ip,
        "abuse_score": score,
        "total_reports": reports,
        "country": country,
        "risk_level": risk,
        "source": "SIMULATION (No API Key)"
    }

def check_ip_abuseipdb(ip, api_key):
    url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({
        "ipAddress": ip,
        "maxAgeInDays": "90"
    })
    req = urllib.request.Request(url, headers={
        "Key": api_key,
        "Accept": "application/json"
    })
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))["data"]
        score = data["abuseConfidenceScore"]
        risk = "CRITICAL" if score >= 90 else "HIGH" if score >= 50 else "MEDIUM" if score >= 20 else "LOW"
        return {
            "ip": ip,
            "abuse_score": score,
            "total_reports": data["totalReports"],
            "country": data.get("countryCode", "N/A"),
            "risk_level": risk,
            "source": "AbuseIPDB API"
        }

def main():
    load_env(ENV_FILE)
    api_key = os.getenv("ABUSEIPDB_API_KEY", "")
    use_mock = not api_key or api_key == "your_api_key_here"

    target_ips = ["103.145.12.77", "45.134.26.91", "185.220.101.4", "8.8.8.8"]
    results = []

    print("=== THREAT INTELLIGENCE IP CHECKER ===")
    print(f"Mode : {'SIMULASI (Mock)' if use_mock else 'LIVE (AbuseIPDB API)'}\n")

    for ip in target_ips:
        try:
            res = mock_check(ip) if use_mock else check_ip_abuseipdb(ip, api_key)
        except Exception as e:
            print(f"[!] Gagal mengecek {ip}: {e}")
            continue

        res["checked_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        results.append(res)
        print(f"[{res['risk_level']:8}] {res['ip']:15} | Score: {res['abuse_score']:3}% | Reports: {res['total_reports']:3} | Country: {res['country']}")

    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["checked_at", "ip", "abuse_score", "total_reports", "country", "risk_level", "source"]
        )
        writer.writeheader()
        writer.writerows(results)

    print(f"\n[+] Laporan tersimpan di {OUTPUT_CSV}")

if __name__ == "__main__":
    main()