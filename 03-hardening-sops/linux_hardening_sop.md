# SOP: Basic Linux Server Hardening

Tujuan dokumen ini adalah memberikan panduan standar pengamanan dasar (_baseline hardening_) untuk server Ubuntu/Debian agar terlindung dari serangan umum.

## 1. Pembaruan Sistem Rutin

Pastikan semua _security patch_ terbaru sudah terpasang:

```bash
sudo apt update && sudo apt upgrade -y
```

## 2. Pengamanan SSH (`/etc/ssh/sshd_config`)

1. Matikan login langsung untuk user `root`:
   ```text
   PermitRootLogin no
   ```
2. Nonaktifkan login berbasis password setelah _SSH Key_ terpasang:
   ```text
   PasswordAuthentication no
   ```
3. Restart layanan SSH:
   ```bash
   sudo systemctl restart ssh
   ```

## 3. Konfigurasi Firewall (UFW)

Terapkan prinsip _default deny_ (blokir semua koneksi masuk kecuali yang dibutuhkan):

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment 'SSH'
sudo ufw allow 80/tcp comment 'HTTP'
sudo ufw allow 443/tcp comment 'HTTPS'
sudo ufw enable
```

## 4. Nonaktifkan Layanan Tidak Terpakai

Periksa port yang sedang terbuka dan matikan layanan lama yang tidak aman (seperti Telnet/FTP):

```bash
ss -tulnp
sudo systemctl disable --now telnet 2>/dev/null || true
```
