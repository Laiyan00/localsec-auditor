import requests
from urllib.parse import urlparse
import ipaddress

ALLOWED_HOSTNAMES = {"localhost", "127.0.0.1", "::1", "[::1]"}

SENSITIVE_PATHS = [
    {
        "path": ".env",
        "name": "File Lingkungan (.env)",
        "high_risk": True,
        "desc": "File .env berpotensi membocorkan kredensial database, API key, dan secret key aplikasi.",
        "remediation": "Cegah akses langsung ke file sensitif pada konfigurasi web server.\n\n# Apache (.htaccess)\n<FilesMatch \"^\\.env\">\n    Require all denied\n</FilesMatch>\n\n# Nginx\nlocation ~ /\\.env {\n    deny all;\n}"
    },
    {
        "path": ".git/HEAD",
        "name": "Repositori Git (.git/HEAD)",
        "high_risk": True,
        "desc": "Folder .git terbuka yang memungkinkan unduhan source code lengkap dan riwayat commit.",
        "remediation": "Blokir akses ke folder .git di web server.\n\n# Apache (.htaccess)\nRedirectMatch 404 /\\.git\n\n# Nginx\nlocation ~ /\\.git {\n    deny all;\n}"
    },
    {
        "path": "database.sql",
        "name": "File Dump Database (database.sql)",
        "high_risk": True,
        "desc": "File cadangan SQL dapat diunduh secara bebas oleh pengguna tak berwenang.",
        "remediation": "Pindahkan file backup SQL ke luar root direktori publik (webroot).\n\n# Apache (.htaccess)\n<FilesMatch \"\\.sql$\">\n    Require all denied\n</FilesMatch>"
    },
    {
        "path": "database.example.php",
        "name": "File Konfigurasi Contoh (database.example.php)",
        "high_risk": False,
        "desc": "File contoh skema konfigurasi dapat memberikan petunjuk struktur aplikasi.",
        "remediation": "Hapus file *.example atau *.sample yang tidak digunakan di environment produksi/dev publik."
    },
    {
        "path": "phpinfo.php",
        "name": "Halaman Informasi PHP (phpinfo.php)",
        "high_risk": False,
        "desc": "Fungsi phpinfo() membocorkan versi PHP, path internal, modul aktif, dan konfigurasi server.",
        "remediation": "Hapus file phpinfo.php atau batasi akses hanya untuk sesi internal pengembang."
    }
]


def validate_target_url(url_string):
    """
    Memvalidasi bahwa URL hanya mengarah ke localhost/127.0.0.1/::1
    Mengembalikan (is_valid, normalized_url, error_message)
    """
    if not url_string:
        return False, None, "URL target tidak boleh kosong."

    url_string = url_string.strip()
    if not (url_string.startswith("http://") or url_string.startswith("https://")):
        url_string = "http://" + url_string

    try:
        parsed = urlparse(url_string)
    except Exception as e:
        return False, None, f"Format URL tidak valid: {str(e)}"

    if parsed.scheme not in ("http", "https"):
        return False, None, "Hanya skema HTTP dan HTTPS yang diizinkan."

    # Cegah format userinfo seperti http://user:pass@localhost
    if parsed.username or parsed.password:
        return False, None, "URL dengan kredensial userinfo (@) tidak diizinkan."

    hostname = parsed.hostname
    if not hostname:
        return False, None, "Hostname URL tidak ditemukan."

    hostname_lower = hostname.lower()

    if hostname_lower in ALLOWED_HOSTNAMES:
        normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        if normalized.endswith("/") and len(parsed.path) <= 1:
            normalized = normalized.rstrip("/")
        return True, normalized, None

    try:
        ip_obj = ipaddress.ip_address(hostname_lower)
        if ip_obj.is_loopback:
            normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            if normalized.endswith("/") and len(parsed.path) <= 1:
                normalized = normalized.rstrip("/")
            return True, normalized, None
        else:
            return False, None, f"Host '{hostname}' bukan alamat loopback lokal. Audit dibatasi khusus localhost."
    except ValueError:
        pass

    return False, None, f"Audit ditolak. Host '{hostname}' tidak diizinkan. Hanya target localhost / 127.0.0.1 / ::1 yang diperbolehkan."


def audit_target(target_url):
    """
    Melakukan inspeksi keamanan terhadap target_url lokal.
    Mengembalikan dict hasil audit.
    """
    is_valid, normalized_url, err_msg = validate_target_url(target_url)
    if not is_valid:
        raise ValueError(err_msg)

    findings = []

    # 1. Main HTTP Request (GET dengan allow_redirects=False, timeout=3)
    try:
        main_resp = requests.get(
            normalized_url,
            allow_redirects=False,
            timeout=3,
            headers={"User-Agent": "LocalSec-Auditor/1.0"}
        )
        headers = main_resp.headers
        cookies_header = main_resp.headers.get("Set-Cookie")
        is_https = normalized_url.startswith("https://")
    except requests.exceptions.RequestException as req_err:
        raise ConnectionError(f"Gagal terhubung ke target '{normalized_url}': {str(req_err)}")

    # 2. Check HTTP Security Headers
    # 2.1 Content-Security-Policy
    csp = headers.get("Content-Security-Policy")
    if not csp:
        findings.append({
            "id": "missing-csp",
            "title": "Content-Security-Policy (CSP) Tidak Ditemukan",
            "severity": "Medium",
            "category": "A05:2021 - Security Misconfiguration",
            "description": "Header Content-Security-Policy membantu mencegah serangan Cross-Site Scripting (XSS) dan injeksi data.",
            "evidence": "Header 'Content-Security-Policy' tidak ada dalam respons HTTP.",
            "remediation": "# Apache (.htaccess)\nHeader set Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none';\"\n\n# PHP\nheader(\"Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';\");\n\n# Flask\n@app.after_request\ndef add_csp(response):\n    response.headers['Content-Security-Policy'] = \"default-src 'self'; script-src 'self';\"\n    return response"
        })
    elif "unsafe-inline" in csp or "unsafe-eval" in csp or "*" in csp:
        findings.append({
            "id": "weak-csp",
            "title": "Content-Security-Policy (CSP) Terlalu Longgar",
            "severity": "Low",
            "category": "A05:2021 - Security Misconfiguration",
            "description": "CSP berisi arahan yang berpotensi tidak aman seperti 'unsafe-inline' atau 'unsafe-eval'.",
            "evidence": f"CSP: {csp}",
            "remediation": "Batasi penggunaan 'unsafe-inline' dan hilangkan 'unsafe-eval' dalam kebijakan CSP."
        })
    else:
        findings.append({
            "id": "pass-csp",
            "title": "Content-Security-Policy Terkonfigurasi",
            "severity": "Pass",
            "category": "A05:2021 - Security Misconfiguration",
            "description": "Header Content-Security-Policy ditemukan.",
            "evidence": f"CSP: {csp[:80]}...",
            "remediation": "Pertahankan kebijakan CSP yang ketat."
        })

    # 2.2 X-Frame-Options
    xfo = headers.get("X-Frame-Options")
    if not xfo:
        findings.append({
            "id": "missing-xfo",
            "title": "X-Frame-Options Tidak Ditemukan",
            "severity": "Low",
            "category": "A05:2021 - Security Misconfiguration",
            "description": "Header X-Frame-Options melindungi aplikasi dari serangan Clickjacking.",
            "evidence": "Header 'X-Frame-Options' tidak ada dalam respons HTTP.",
            "remediation": "# Apache (.htaccess)\nHeader always set X-Frame-Options \"DENY\"\n\n# PHP\nheader('X-Frame-Options: SAMEORIGIN');\n\n# Flask\n@app.after_request\ndef add_xfo(res):\n    res.headers['X-Frame-Options'] = 'SAMEORIGIN'\n    return res"
        })
    else:
        findings.append({
            "id": "pass-xfo",
            "title": "X-Frame-Options Terkonfigurasi",
            "severity": "Pass",
            "category": "A05:2021 - Security Misconfiguration",
            "description": "Header X-Frame-Options aktif untuk mencegah Clickjacking.",
            "evidence": f"X-Frame-Options: {xfo}",
            "remediation": "Konfigurasi X-Frame-Options sudah tepat."
        })

    # 2.3 X-Content-Type-Options
    xcto = headers.get("X-Content-Type-Options")
    if not xcto or xcto.lower() != "nosniff":
        findings.append({
            "id": "missing-xcto",
            "title": "X-Content-Type-Options Hilang atau Tidak Nosniff",
            "severity": "Low",
            "category": "A05:2021 - Security Misconfiguration",
            "description": "Mencegah browser melakukan MIME-sniffing pada respon bernilai beda.",
            "evidence": f"X-Content-Type-Options: {xcto if xcto else 'Tidak ada'}",
            "remediation": "# Apache (.htaccess)\nHeader set X-Content-Type-Options \"nosniff\"\n\n# PHP\nheader('X-Content-Type-Options: nosniff');\n\n# Flask\n@app.after_request\ndef add_xcto(res):\n    res.headers['X-Content-Type-Options'] = 'nosniff'\n    return res"
        })
    else:
        findings.append({
            "id": "pass-xcto",
            "title": "X-Content-Type-Options Terkonfigurasi (nosniff)",
            "severity": "Pass",
            "category": "A05:2021 - Security Misconfiguration",
            "description": "MIME-sniffing berhasil dicegah.",
            "evidence": f"X-Content-Type-Options: {xcto}",
            "remediation": "Konfigurasi MIME-sniffing sudah aman."
        })

    # 2.4 Strict-Transport-Security (HSTS)
    hsts = headers.get("Strict-Transport-Security")
    if is_https:
        if not hsts:
            findings.append({
                "id": "missing-hsts",
                "title": "Strict-Transport-Security (HSTS) Tidak Ditemukan",
                "severity": "Low",
                "category": "A05:2021 - Security Misconfiguration",
                "description": "Pada koneksi HTTPS, HSTS memaksa klien menggunakan HTTPS secara konsisten.",
                "evidence": "Header 'Strict-Transport-Security' tidak diset pada koneksi HTTPS.",
                "remediation": "# Apache (.htaccess)\nHeader set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n\n# PHP\nheader('Strict-Transport-Security: max-age=31536000; includeSubDomains');"
            })
        else:
            findings.append({
                "id": "pass-hsts",
                "title": "Strict-Transport-Security (HSTS) Aktif",
                "severity": "Pass",
                "category": "A05:2021 - Security Misconfiguration",
                "description": "HSTS terpasang dengan baik pada koneksi HTTPS.",
                "evidence": f"Strict-Transport-Security: {hsts}",
                "remediation": "Konfigurasi HSTS sudah aman."
            })
    else:
        findings.append({
            "id": "info-hsts",
            "title": "HSTS Dilewati (Koneksi HTTP Lokal)",
            "severity": "Pass",
            "category": "A05:2021 - Security Misconfiguration",
            "description": "HSTS hanya efektif pada HTTPS. Target saat ini menggunakan HTTP lokal.",
            "evidence": "Target menggunakan skema http://",
            "remediation": "Aktifkan HTTPS / SSL sertifikat jika server akan digunakan pada staging/produksi."
        })

    # 2.5 Referrer-Policy
    ref_pol = headers.get("Referrer-Policy")
    if not ref_pol:
        findings.append({
            "id": "missing-referrer-policy",
            "title": "Referrer-Policy Tidak Ditemukan",
            "severity": "Low",
            "category": "A05:2021 - Security Misconfiguration",
            "description": "Referrer-Policy mengontrol informasi header Referer yang dikirimkan saat navigasi.",
            "evidence": "Header 'Referrer-Policy' tidak ada.",
            "remediation": "# Apache (.htaccess)\nHeader set Referrer-Policy \"no-referrer-when-downgrade\"\n\n# PHP\nheader('Referrer-Policy: strict-origin-when-cross-origin');"
        })
    else:
        findings.append({
            "id": "pass-referrer-policy",
            "title": "Referrer-Policy Terkonfigurasi",
            "severity": "Pass",
            "category": "A05:2021 - Security Misconfiguration",
            "description": "Pengiriman header Referer dikontrol dengan baik.",
            "evidence": f"Referrer-Policy: {ref_pol}",
            "remediation": "Konfigurasi Referrer-Policy sudah aman."
        })

    # 3. Check Cookie Security Flags
    raw_cookies = main_resp.raw.headers.getlist('Set-Cookie') if hasattr(main_resp, 'raw') and hasattr(main_resp.raw, 'headers') else []
    if not raw_cookies and cookies_header:
        raw_cookies = [cookies_header]

    if not raw_cookies:
        findings.append({
            "id": "pass-cookies",
            "title": "Tidak Ada Cookie Ditetapkan",
            "severity": "Pass",
            "category": "A01:2021 - Broken Access Control",
            "description": "Server tidak menyetel cookie pada respons awal.",
            "evidence": "Tidak ada header Set-Cookie dalam respon.",
            "remediation": "Tidak ada tindakan yang diperlukan."
        })
    else:
        for idx, cookie_str in enumerate(raw_cookies):
            cookie_parts = [p.strip() for p in cookie_str.split(';')]
            cookie_name = cookie_parts[0].split('=')[0] if '=' in cookie_parts[0] else cookie_parts[0]
            cookie_lower = cookie_str.lower()

            has_httponly = "httponly" in cookie_lower
            has_samesite = "samesite" in cookie_lower
            has_secure = "secure" in cookie_lower

            if not has_httponly:
                findings.append({
                    "id": f"cookie-httponly-{idx}",
                    "title": f"Flag HttpOnly Hilang pada Cookie '{cookie_name}'",
                    "severity": "Medium",
                    "category": "A01:2021 - Broken Access Control",
                    "description": "Tanpa flag HttpOnly, cookie dapat diakses oleh skrip client-side (XSS theft).",
                    "evidence": f"Set-Cookie: {cookie_str}",
                    "remediation": "# PHP\nsetcookie('name', 'val', ['httponly' => true, 'samesite' => 'Lax']);\n\n# Flask\nresponse.set_cookie('name', 'val', httponly=True, samesite='Lax')"
                })

            if not has_samesite:
                findings.append({
                    "id": f"cookie-samesite-{idx}",
                    "title": f"Flag SameSite Hilang pada Cookie '{cookie_name}'",
                    "severity": "Low",
                    "category": "A01:2021 - Broken Access Control",
                    "description": "SameSite membantu mencegah Cross-Site Request Forgery (CSRF).",
                    "evidence": f"Set-Cookie: {cookie_str}",
                    "remediation": "Tambahkan SameSite=Lax atau SameSite=Strict pada Cookie."
                })

            if is_https and not has_secure:
                findings.append({
                    "id": f"cookie-secure-{idx}",
                    "title": f"Flag Secure Hilang pada Cookie '{cookie_name}' (Koneksi HTTPS)",
                    "severity": "Low",
                    "category": "A05:2021 - Security Misconfiguration",
                    "description": "Flag Secure memastikan cookie hanya dikirim melalui koneksi terenkripsi (HTTPS).",
                    "evidence": f"Set-Cookie: {cookie_str}",
                    "remediation": "Tambahkan atribut Secure pada cookie saat berjalan di lingkungan HTTPS."
                })

    # 4. Check Development File Exposure (Menggunakan HEAD request ONLY)
    base_target = normalized_url.rstrip("/")
    for item in SENSITIVE_PATHS:
        target_file_url = f"{base_target}/{item['path']}"
        try:
            head_resp = requests.head(
                target_file_url,
                allow_redirects=False,
                timeout=3,
                headers={"User-Agent": "LocalSec-Auditor/1.0"}
            )
            status_code = head_resp.status_code
            content_type = head_resp.headers.get("Content-Type", "Unknown")

            if status_code == 200:
                sev = "High" if item["high_risk"] else "Medium"
                findings.append({
                    "id": f"exposed-{item['path'].replace('.', '_').replace('/', '_')}",
                    "title": f"Potensi Eksposur {item['name']}",
                    "severity": sev,
                    "category": "A05:2021 - Security Misconfiguration",
                    "description": f"File sensitif '{item['path']}' memberikan respons HTTP 200 OK. {item['desc']}",
                    "evidence": f"HEAD {target_file_url} -> Status: 200 OK, Content-Type: {content_type}",
                    "remediation": item["remediation"]
                })
            elif status_code in (403, 404):
                findings.append({
                    "id": f"pass-{item['path'].replace('.', '_').replace('/', '_')}",
                    "title": f"File {item['path']} Terlindungi ({status_code})",
                    "severity": "Pass",
                    "category": "A05:2021 - Security Misconfiguration",
                    "description": f"Akses ke '{item['path']}' ditolak atau file tidak ada.",
                    "evidence": f"HEAD {target_file_url} -> Status: {status_code}",
                    "remediation": "Konfigurasi proteksi path sudah baik."
                })
            else:
                findings.append({
                    "id": f"info-{item['path'].replace('.', '_').replace('/', '_')}",
                    "title": f"Pemeriksaan {item['path']} Mengembalikan Status {status_code}",
                    "severity": "Pass",
                    "category": "A05:2021 - Security Misconfiguration",
                    "description": f"Pemeriksaan path {item['path']} menghasilkan status {status_code}.",
                    "evidence": f"HEAD {target_file_url} -> Status: {status_code}",
                    "remediation": "Periksa penanganan status HTTP server."
                })
        except requests.exceptions.RequestException as e:
            findings.append({
                "id": f"error-path-{item['path'].replace('.', '_').replace('/', '_')}",
                "title": f"Gagal Memeriksa Path {item['path']}",
                "severity": "Pass",
                "category": "A05:2021 - Security Misconfiguration",
                "description": f"Tidak dapat terhubung saat memeriksa path {item['path']}.",
                "evidence": f"Error: {str(e)}",
                "remediation": "Pastikan web server merespon request HEAD dengan stabil."
            })

    # 5. Calculate Score & Summary
    summary = {"High": 0, "Medium": 0, "Low": 0, "Pass": 0}
    penalties = 0
    for f in findings:
        sev = f.get("severity", "Pass")
        summary[sev] = summary.get(sev, 0) + 1
        if sev == "High":
            penalties += 20
        elif sev == "Medium":
            penalties += 10
        elif sev == "Low":
            penalties += 5

    score = max(0, min(100, 100 - penalties))

    return {
        "target_url": normalized_url,
        "score": score,
        "summary": summary,
        "findings": findings
    }