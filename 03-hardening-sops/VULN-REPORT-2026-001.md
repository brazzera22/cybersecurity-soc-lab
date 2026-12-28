# Vulnerability Assessment Report: VULN-REPORT-2026-001

- **Target Audit:** Local Lab Container / Server (`192.168.1.10`)
- **Tools:** Nmap 7.9x, Manual Configuration Audit
- **Tanggal Audit:** 28 Desember 2026
- **Status:** Open (Menunggu Remediasi)

## Ringkasan Temuan

| ID        | Port / Service     | Kerentanan                                                   | Severity | Status |
| :-------- | :----------------- | :----------------------------------------------------------- | :------- | :----- |
| `VULN-01` | `22/tcp` (OpenSSH) | Login `root` via SSH masih diizinkan (`PermitRootLogin yes`) | HIGH     | Open   |
| `VULN-02` | `23/tcp` (Telnet)  | Layanan Telnet aktif (mengirim kredensial dalam _plaintext_) | CRITICAL | Open   |
| `VULN-03` | `3306/tcp` (MySQL) | Port database terbuka ke publik (`0.0.0.0:3306`)             | HIGH     | Open   |
| `VULN-04` | `80/tcp` (HTTP)    | Tidak ada pengalihan otomatis ke HTTPS (`443/tcp`)           | MEDIUM   | Open   |

## Rekomendasi Perbaikan (Remediation)

1. **`VULN-01` (SSH):** Matikan `PermitRootLogin` dan gunakan autentikasi _SSH Key_.
2. **`VULN-02` (Telnet):** Nonaktifkan layanan Telnet segera (`systemctl disable --now telnet`) dan gunakan SSH.
3. **`VULN-03` (MySQL):** Ubah konfigurasi _bind-address_ menjadi `127.0.0.1` atau batasi akses hanya dari jaringan internal lewat _firewall_ UFW.
4. **`VULN-04` (HTTP):** Pasang sertifikat TLS/SSL dan arahkan semua trafik port `80` ke port `443`.
