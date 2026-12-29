from flask import Flask, render_template, request, jsonify, make_response
from database import (
    init_db, save_audit, get_recent_audits, get_audit_by_id,
    delete_audit_by_id, get_previous_score
)
from scanner import audit_target, validate_target_url

app = Flask(__name__)

# Inisialisasi database SQLite saat startup
init_db()

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json() or {}
    target_url = data.get("target_url")

    if not target_url:
        return jsonify({"error": "URL target wajib diisi."}), 400

    # Validasi URL lokal terlebih dahulu sebelum scan
    is_valid, normalized_url, err_msg = validate_target_url(target_url)
    if not is_valid:
        return jsonify({"error": err_msg}), 400

    try:
        result = audit_target(normalized_url)
    except ValueError as ve:
        return jsonify({"error": str(ve)}), 400
    except ConnectionError as ce:
        return jsonify({"error": str(ce)}), 502
    except Exception as e:
        return jsonify({"error": f"Terjadi kesalahan saat audit: {str(e)}"}), 500

    current_score = result["score"]
    previous_score = get_previous_score(normalized_url)

    if previous_score is not None:
        score_delta = current_score - previous_score
    else:
        score_delta = 0

    result["score_delta"] = score_delta

    # Simpan ke database SQLite
    audit_id = save_audit(
        target_url=normalized_url,
        score=current_score,
        score_delta=score_delta,
        findings=result["findings"],
        summary=result["summary"]
    )

    result["id"] = audit_id
    result["previous_score"] = previous_score

    return jsonify(result), 200

@app.route("/api/audits", methods=["GET"])
def api_get_audits():
    audits = get_recent_audits(limit=50)
    return jsonify(audits), 200

@app.route("/api/audits/<int:audit_id>", methods=["GET"])
def api_get_audit_detail(audit_id):
    audit = get_audit_by_id(audit_id)
    if not audit:
        return jsonify({"error": "Riwayat audit tidak ditemukan."}), 404
    return jsonify(audit), 200

@app.route("/api/audits/<int:audit_id>", methods=["DELETE"])
def api_delete_audit(audit_id):
    deleted = delete_audit_by_id(audit_id)
    if not deleted:
        return jsonify({"error": "Riwayat audit tidak ditemukan atau gagal dihapus."}), 404
    return jsonify({"message": "Riwayat audit berhasil dihapus."}), 200

@app.route("/api/audits/<int:audit_id>/export", methods=["GET"])
def api_export_markdown(audit_id):
    audit = get_audit_by_id(audit_id)
    if not audit:
        return "Riwayat audit tidak ditemukan.", 404

    delta_str = f"+{audit['score_delta']}" if audit['score_delta'] > 0 else str(audit['score_delta'])
    if audit['score_delta'] == 0:
        delta_str = "0"

    md_lines = [
        "# 🛡️ LocalSec Auditor - Laporan Audit Keamanan",
        "",
        f"- **Target URL:** `{audit['target_url']}`",
        f"- **Waktu Audit:** `{audit['timestamp']}`",
        f"- **Skor Keamanan:** **{audit['score']} / 100** (Selisih dibanding sebelumnya: `{delta_str}`)",
        "",
        "---",
        "",
        "## 📊 Ringkasan Temuan",
        f"- 🔴 **High Severity:** {audit['summary'].get('High', 0)}",
        f"- 🟠 **Medium Severity:** {audit['summary'].get('Medium', 0)}",
        f"- 🟡 **Low Severity:** {audit['summary'].get('Low', 0)}",
        f"- 🟢 **Pass / Aman:** {audit['summary'].get('Pass', 0)}",
        "",
        "---",
        "",
        "## 🔍 Detail Temuan & Remidiasi",
        ""
    ]

    for idx, f in enumerate(audit.get('findings', []), 1):
        md_lines.append(f"### {idx}. [{f.get('severity', 'Pass')}] {f.get('title', 'Temuan')}")
        md_lines.append(f"- **Kategori OWASP:** {f.get('category', 'N/A')}")
        md_lines.append(f"- **Deskripsi:** {f.get('description', '')}")
        md_lines.append(f"- **Bukti / Header:** `{f.get('evidence', '')}`")
        md_lines.append("")
        md_lines.append("**Saran Perbaikan / Remidiasi:**")
        md_lines.append("```")
        md_lines.append(f"{f.get('remediation', 'Tidak ada catatan.')}")
        md_lines.append("```")
        md_lines.append("")
        md_lines.append("---")
        md_lines.append("")

    markdown_content = "\n".join(md_lines)
    filename = f"localsec-audit-{audit['id']}-{audit['target_url'].replace('://', '_').replace(':', '_')}.md"

    response = make_response(markdown_content)
    response.headers["Content-Type"] = "text/markdown; charset=utf-8"
    response.headers["Content-Disposition"] = f"attachment; filename={filename}"
    return response

if __name__ == "__main__":
    # Bind server Flask ke 127.0.0.1, port 5000, debug=False sesuai batasan keamanan
    app.run(host="127.0.0.1", port=5000, debug=False)
