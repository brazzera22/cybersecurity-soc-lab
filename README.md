# 🛡️ Cybersecurity SOC Lab

Portofolio _hands-on_ di bidang **Blue Team / SOC Analyst (Defensive Security)** yang menggabungkan analisis data log, inspeksi lalu lintas jaringan, dokumentasi _hardening_ sistem, dan otomatisasi _threat intelligence_.

## 📂 Struktur Proyek

| Folder                      | Deskripsi                                                                        | Tech Stack                           |
| :-------------------------- | :------------------------------------------------------------------------------- | :----------------------------------- |
| `01-log-analysis/`          | Parsing dan deteksi anomali dari log serangan (SSH brute force, SQLi, port scan) | Python, Pandas, Matplotlib / Grafana |
| `02-network-pcap-analysis/` | Analisis file `.pcap` untuk mengidentifikasi aktivitas jaringan mencurigakan     | Wireshark / tshark, Python           |
| `03-hardening-sops/`        | Laporan _Vulnerability Assessment_ lokal & SOP pengamanan Linux/Windows          | Docker, Nmap, UFW                    |
| `04-threat-intel-script/`   | Skrip modular pengecek reputasi IP/URL/Hash otomatis                             | Python, API, `.env`                  |

## 🚀 Status Pengerjaan

- [x] Inisialisasi repositori & struktur folder
- [ ] **Proyek 1:** Mini Log Analysis & Alerting (`01-log-analysis`)
- [ ] **Proyek 2:** Network Traffic Analysis (`02-network-pcap-analysis`)
- [ ] **Proyek 3:** Local Vulnerability Assessment & Hardening (`03-hardening-sops`)
- [ ] **Proyek 4:** Threat Intelligence CLI Tool (`04-threat-intel-script`)

## 🧰 Environment

- **OS:** Windows 11 + Ubuntu (WSL 2)
- **Tools:** Python 3, Docker Desktop, Git
