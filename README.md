# 🛡️ LocalSec Auditor

**LocalSec Auditor** adalah aplikasi web lokal untuk mengaudit konfigurasi keamanan dasar server development lokal (`localhost`).

## ✨ Fitur Utama
- **Validasi URL Lokal (SSRF Prevention):** Hanya mengizinkan target `localhost`, `127.0.0.1`, atau `::1`.
- **Audit Engine (`scanner.py`):** Cek Security Headers (CSP, X-Frame-Options, X-Content-Type-Options, HSTS, Referrer-Policy), flag Cookie (`HttpOnly`, `SameSite`, `Secure`), dan eksposur file sensitif (`.env`, `.git`, `.sql`) menggunakan method `HEAD` non-invasif.
- **Skor & Remidiasi:** Perhitungan skor `0-100` dengan saran perbaikan konkret.
- **Riwayat & Ekspor Markdown:** Penyimpanan riwayat ke SQLite, perbandingan selisih skor (`score_delta`), dan ekspor laporan `.md`.

## 🛠️ Instalasi & Menjalankan (Windows PowerShell)

1. **Buat Virtual Environment:**
   ```powershell
   python -m venv .venv
   ```
2. **Aktifkan Virtual Environment:**
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
3. **Instal Dependensi:**
   ```powershell
   python -m pip install -r requirements.txt
   ```
4. **Jalankan Aplikasi:**
   ```powershell
   python app.py
   ```
   Akses dashboard di browser melalui: `http://127.0.0.1:5000`

## ⚠️ Batasan Ruang Lingkup
Alat ini dibatasi khusus untuk server development milik sendiri (`localhost` / loopback). Target eksternal akan ditolak secara otomatis.
