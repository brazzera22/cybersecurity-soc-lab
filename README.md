# Cybersecurity SOC Lab

Portofolio _hands-on_ di bidang **Blue Team / SOC Analyst (Defensive Security)** yang menggabungkan analisis data log, inspeksi lalu lintas jaringan, dokumentasi _hardening_ sistem, dan otomatisasi _threat intelligence_.

## Struktur Proyek

| Folder                      | Deskripsi                                                                                 | Tech Stack                    |
| :-------------------------- | :---------------------------------------------------------------------------------------- | :---------------------------- |
| `01-log-analysis/`          | Generator & analyzer log SSH untuk mendeteksi serangan _brute force_                      | Python, Regex, CSV/JSON       |
| `02-network-pcap-analysis/` | Analisis trafik jaringan (Port Scan, C2 Port `4444`, Data Exfiltration) + laporan insiden | Python, CSV, Markdown         |
| `03-hardening-sops/`        | Laporan _Vulnerability Assessment_ lokal & SOP pengamanan server Linux                    | Nmap, UFW, OpenSSH            |
| `04-threat-intel-script/`   | Skrip modular pengecek reputasi IP otomatis dengan dukungan API AbuseIPDB & `.env`        | Python, AbuseIPDB API, `.env` |

## Status Pengerjaan

- [x] Inisialisasi repositori & struktur folder
- [x] **Proyek 1:** Mini Log Analysis & Alerting (`01-log-analysis`)
- [x] **Proyek 2:** Network Traffic Analysis (`02-network-pcap-analysis`)
- [x] **Proyek 3:** Local Vulnerability Assessment & Hardening (`03-hardening-sops`)
- [x] **Proyek 4:** Threat Intelligence CLI Tool (`04-threat-intel-script`)

## Preview Output Terminal

### 1. SSH Brute Force Log Analysis

![SSH Log Analysis Output](images/01_log_analysis.png)

### 2. Network Traffic Anomaly Detection

![Network Traffic Analysis Output](images/02_network_analysis.png)

### 3. Threat Intelligence IP Reputation Checker

![Threat Intel IP Checker Output](images/04_threat_intel.png)

## Cara Menjalankan (Quick Start)

```bash
# Proyek 1: Log Analysis
python3 01-log-analysis/generate_logs.py
python3 01-log-analysis/analyze_logs.py

# Proyek 2: Network Traffic Analysis
python3 02-network-pcap-analysis/generate_traffic.py
python3 02-network-pcap-analysis/analyze_traffic.py

# Proyek 4: Threat Intelligence IP Checker
python3 04-threat-intel-script/check_ip_reputation.py
```

## Environment

- **OS:** Windows 11 + Ubuntu (WSL 2)
- **Tools:** Python 3, Docker Desktop, Git
