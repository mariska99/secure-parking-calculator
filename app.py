"""Secure Containerized Parking Calculator Web Application.

Implements the Parking Fee Calculation & Billing service (matching the group
Parking REST API domain: Mobil Rp3.000/jam, Motor Rp2.000/jam, Truk Rp6.000/jam)
with full security hardening for the Secure Containerized Application task:
- Authentication (Werkzeug password hashing)
- Authorization / RBAC (ADMIN: full CRUD & /admin; USER: Read & Simulator Preview)
- Least Privilege (application RBAC + non-root Docker user)
- Environment-based Secret Management (.env, zero hardcoded credentials)
- Parameterized SQLite queries, CSRF protection, security headers, & audit logs
"""

from __future__ import annotations

import functools
import hmac
import math
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

TARIF_DEFAULT: dict[str, int] = {
    "Mobil": 3000,
    "Motor": 2000,
    "Truk": 6000,
}


def load_local_env(env_path: str) -> None:
    """Load key=value pairs from a local .env file without overriding existing env vars."""
    if not os.path.isfile(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, value)


load_local_env(os.path.join(BASE_DIR, ".env"))


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Application factory for the Secure Parking Calculator app."""
    app = Flask(__name__, template_folder="templates", static_folder="static")

    secret_key = os.environ.get("FLASK_SECRET_KEY")
    if not secret_key:
        secret_key = secrets.token_hex(32)
        app.logger.warning(
            "FLASK_SECRET_KEY is not set; using an ephemeral runtime key."
        )

    default_db_path = os.path.join(BASE_DIR, "data", "calculator.db")
    app.config.from_mapping(
        SECRET_KEY=secret_key,
        DATABASE_PATH=os.environ.get("DATABASE_PATH", default_db_path),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower()
        == "true",
    )

    if test_config:
        app.config.update(test_config)

    register_db_handlers(app)
    register_security_hooks(app)
    register_routes(app)

    with app.app_context():
        init_db(app)

    return app


# ---------------------------------------------------------------------------
# Parking Duration & Fee Calculator Engine (matches Parking project logic)
# ---------------------------------------------------------------------------


def parse_duration_hours(jam_masuk_str: str, jam_keluar_str: str) -> float:
    """Calculate parking duration in hours rounded up (minimum 1 hour)."""
    if not jam_masuk_str or not jam_keluar_str:
        raise ValueError("Jam masuk dan jam keluar harus diisi jika lama parkir kosong.")

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%H:%M:%S",
        "%H:%M",
    ]
    t_in = None
    t_out = None
    for fmt in formats:
        if t_in is None:
            try:
                t_in = datetime.strptime(jam_masuk_str.strip(), fmt)
            except ValueError:
                pass
        if t_out is None:
            try:
                t_out = datetime.strptime(jam_keluar_str.strip(), fmt)
            except ValueError:
                pass

    if t_in is None or t_out is None:
        raise ValueError("Format jam tidak valid. Gunakan format HH:MM (contoh: 08:00).")

    if t_in.year == 1900 and t_out.year != 1900:
        t_in = t_in.replace(year=t_out.year, month=t_out.month, day=t_out.day)
    elif t_out.year == 1900 and t_in.year != 1900:
        t_out = t_out.replace(year=t_in.year, month=t_in.month, day=t_in.day)

    total_seconds = (t_out - t_in).total_seconds()
    if total_seconds < 0:
        total_seconds += 24 * 3600

    hours = total_seconds / 3600.0
    if hours <= 0:
        return 1.0
    return max(1.0, float(math.ceil(hours)))


def format_rupiah(amount: int) -> str:
    """Format integer amount as Rupiah string (e.g. Rp9.000)."""
    return f"Rp{amount:,}".replace(",", ".")


def calculate_parking_bill_values(
    jenis_kendaraan: str,
    jam_masuk: str = "",
    jam_keluar: str = "",
    lama_parkir_raw: Any = None,
    tarif_raw: Any = None,
) -> dict[str, Any]:
    """Validate inputs and compute parking duration, rate, and total fee."""
    vehicle = jenis_kendaraan.strip() if jenis_kendaraan else "Mobil"
    if vehicle not in TARIF_DEFAULT:
        raise ValueError("Jenis kendaraan harus Mobil, Motor, atau Truk.")

    if tarif_raw is not None and str(tarif_raw).strip() != "":
        try:
            tarif_per_jam = int(float(str(tarif_raw).strip()))
        except ValueError as exc:
            raise ValueError("Tarif per jam harus berupa angka valid.") from exc
    else:
        tarif_per_jam = TARIF_DEFAULT[vehicle]

    if tarif_per_jam < 0 or tarif_per_jam > 1_000_000:
        raise ValueError("Tarif per jam harus antara Rp0 sampai Rp1.000.000.")

    if lama_parkir_raw is not None and str(lama_parkir_raw).strip() != "":
        try:
            lama_parkir = float(str(lama_parkir_raw).strip())
        except ValueError as exc:
            raise ValueError("Lama parkir harus berupa angka (jam).") from exc
        if lama_parkir <= 0 or lama_parkir > 720:
            raise ValueError("Lama parkir harus lebih dari 0 dan maksimal 720 jam.")
    else:
        lama_parkir = parse_duration_hours(jam_masuk, jam_keluar)

    total_biaya = int(round(lama_parkir * tarif_per_jam))
    jam_label = int(lama_parkir) if float(lama_parkir).is_integer() else lama_parkir
    detail_hitungan = (
        f"{jam_label} jam × {format_rupiah(tarif_per_jam)} = {format_rupiah(total_biaya)}"
    )

    return {
        "jenis_kendaraan": vehicle,
        "jam_masuk": jam_masuk.strip() or "-",
        "jam_keluar": jam_keluar.strip() or "-",
        "lama_parkir": lama_parkir,
        "tarif_per_jam": tarif_per_jam,
        "total_biaya": total_biaya,
        "total_biaya_formatted": format_rupiah(total_biaya),
        "detail_hitungan": detail_hitungan,
    }


# ---------------------------------------------------------------------------
# Database Layer (Parameterized SQLite)
# ---------------------------------------------------------------------------


def current_db_path() -> str:
    """Resolve current database path from Flask app context."""
    from flask import current_app

    return current_app.config["DATABASE_PATH"]


def get_db(app: Flask | None = None) -> sqlite3.Connection:
    """Return a per-request SQLite connection."""
    if "db" not in g:
        db_path = app.config["DATABASE_PATH"] if app else current_db_path()
        db_dir = os.path.dirname(db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


def register_db_handlers(app: Flask) -> None:
    """Close database connection cleanly on app context teardown."""

    @app.teardown_appcontext
    def close_db(_error: BaseException | None) -> None:
        db = g.pop("db", None)
        if db is not None:
            db.close()


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def init_db(app: Flask) -> None:
    """Initialize SQLite schema and seed accounts strictly from environment variables."""
    db_path = app.config["DATABASE_PATH"]
    db_dir = os.path.dirname(db_path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('ADMIN', 'USER')),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS parking_calculations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                plat_nomor TEXT NOT NULL,
                jenis_kendaraan TEXT NOT NULL,
                jam_masuk TEXT NOT NULL DEFAULT '-',
                jam_keluar TEXT NOT NULL DEFAULT '-',
                lama_parkir REAL NOT NULL,
                tarif_per_jam INTEGER NOT NULL,
                total_biaya INTEGER NOT NULL,
                detail_hitungan TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )

        # Seed users strictly from environment variables (no hardcoded passwords).
        seed_specs = [
            (
                os.environ.get("ADMIN_USERNAME"),
                os.environ.get("ADMIN_PASSWORD"),
                "ADMIN",
            ),
            (
                os.environ.get("USER_USERNAME"),
                os.environ.get("USER_PASSWORD"),
                "USER",
            ),
        ]

        now = _utc_now()
        for uname, raw_pw, role in seed_specs:
            if uname and raw_pw:
                existing = conn.execute(
                    "SELECT id FROM users WHERE username = ?", (uname.strip(),)
                ).fetchone()
                if existing is None:
                    conn.execute(
                        "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                        (uname.strip(), generate_password_hash(raw_pw), role, now),
                    )

        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            app.logger.warning(
                "No users in database. Set ADMIN_USERNAME/ADMIN_PASSWORD and "
                "USER_USERNAME/USER_PASSWORD in environment variables or .env file."
            )

        # Seed sample parking calculations if table is empty.
        calc_count = conn.execute("SELECT COUNT(*) FROM parking_calculations").fetchone()[0]
        if calc_count == 0:
            samples = [
                ("B 1234 XYZ", "Mobil", "08:00", "11:00", 3.0, 3000, 9000, "3 jam × Rp3.000 = Rp9.000", "Parkir reguler pagi", "system"),
                ("D 4321 MTR", "Motor", "08:30", "10:30", 2.0, 2000, 4000, "2 jam × Rp2.000 = Rp4.000", "Pengunjung lobby", "system"),
                ("B 9012 LOG", "Truk", "07:15", "10:15", 3.0, 6000, 18000, "3 jam × Rp6.000 = Rp18.000", "Bongkar muat gudang", "system"),
            ]
            for plat, jenis, j_in, j_out, lama, tarif, total, detail, note, author in samples:
                conn.execute(
                    """
                    INSERT INTO parking_calculations
                    (plat_nomor, jenis_kendaraan, jam_masuk, jam_keluar, lama_parkir,
                     tarif_per_jam, total_biaya, detail_hitungan, note, created_by, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (plat, jenis, j_in, j_out, lama, tarif, total, detail, note, author, now, now),
                )

        conn.commit()
    finally:
        conn.close()


def record_audit_log(
    username: str,
    role: str,
    action: str,
    target: str,
    status: str,
    detail: str = "",
) -> None:
    """Write a security or data-mutation event into the audit_logs table."""
    db = get_db()
    ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
    db.execute(
        """
        INSERT INTO audit_logs (username, role, action, target, status, ip_address, detail, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (username, role, action, target, status, ip_addr, detail, _utc_now()),
    )
    db.commit()


# ---------------------------------------------------------------------------
# Security Hooks, CSRF, and RBAC Decorators
# ---------------------------------------------------------------------------


def get_csrf_token() -> str:
    """Get or generate a per-session CSRF token."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token() -> None:
    """Validate CSRF token on state-changing POST/PUT/DELETE requests."""
    expected = session.get("csrf_token", "")
    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    if not expected or not submitted or not hmac.compare_digest(expected, submitted):
        abort(403, description="CSRF token tidak valid atau kedaluwarsa.")


def register_security_hooks(app: Flask) -> None:
    """Register security headers, template context helpers, and error handlers."""

    @app.context_processor
    def inject_security_context() -> dict[str, Any]:
        return {
            "csrf_token": get_csrf_token,
            "current_user": session.get("username"),
            "current_role": session.get("role"),
            "tarif_default": TARIF_DEFAULT,
            "format_rupiah": format_rupiah,
        }

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:;"
        )
        if session.get("username"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        return response

    @app.errorhandler(403)
    def handle_forbidden(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "ACCESS DENIED", "detail": str(error.description)}), 403
        return (
            render_template(
                "error.html",
                code=403,
                title="403 — ACCESS DENIED",
                message=str(error.description)
                or "Anda tidak memiliki hak akses (Least Privilege / RBAC) untuk membuka halaman ini.",
            ),
            403,
        )


def login_required(view):
    """Require an authenticated user session."""

    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("username"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            flash("Silakan login terlebih dahulu untuk mengakses aplikasi.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def role_required(required_role: str):
    """Enforce RBAC role check and log denied attempts."""

    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            username = session.get("username", "anonymous")
            role = session.get("role", "NONE")
            if role != required_role:
                record_audit_log(
                    username=username,
                    role=role,
                    action="ACCESS_ATTEMPT",
                    target=request.path,
                    status="DENIED",
                    detail=f"Membutuhkan role {required_role}, tetapi user memiliki role {role}.",
                )
                abort(
                    403,
                    description=(
                        f"ACCESS DENIED: Role '{role}' tidak diizinkan mengakses "
                        f"fitur khusus '{required_role}'."
                    ),
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def register_routes(app: Flask) -> None:
    """Register web UI and REST API routes."""

    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "service": "secure-parking-calculator"}), 200

    @app.route("/")
    def index():
        if session.get("username"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            verify_csrf_token()
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or not password:
                flash("Username dan password wajib diisi.", "danger")
                return render_template("login.html"), 400

            db = get_db()
            user = db.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            if user and check_password_hash(user["password_hash"], password):
                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                session["csrf_token"] = secrets.token_urlsafe(32)

                record_audit_log(
                    username=user["username"],
                    role=user["role"],
                    action="LOGIN",
                    target="/login",
                    status="SUCCESS",
                    detail="Autentikasi berhasil.",
                )
                flash(f"Selamat datang, {user['username']} ({user['role']}).", "success")
                return redirect(url_for("dashboard"))

            record_audit_log(
                username=username or "unknown",
                role="UNAUTHENTICATED",
                action="LOGIN",
                target="/login",
                status="FAILED",
                detail="Username atau password salah.",
            )
            flash("Login gagal: username atau password salah.", "danger")
            return render_template("login.html"), 401

        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        verify_csrf_token()
        username = session.get("username", "unknown")
        role = session.get("role", "NONE")
        record_audit_log(
            username=username,
            role=role,
            action="LOGOUT",
            target="/logout",
            status="SUCCESS",
            detail="User keluar dari sesi.",
        )
        session.clear()
        flash("Anda telah keluar dengan aman.", "info")
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        db = get_db()
        search_query = request.args.get("q", "").strip()
        vehicle_filter = request.args.get("jenis", "").strip()

        sql = "SELECT * FROM parking_calculations WHERE 1=1"
        params: list[Any] = []
        if search_query:
            sql += " AND (plat_nomor LIKE ? OR note LIKE ? OR created_by LIKE ?)"
            pattern = f"%{search_query}%"
            params.extend([pattern, pattern, pattern])
        if vehicle_filter:
            sql += " AND jenis_kendaraan = ?"
            params.append(vehicle_filter)
        sql += " ORDER BY id DESC"

        calculations = db.execute(sql, params).fetchall()
        stats = db.execute(
            "SELECT COUNT(*) AS total_count, COALESCE(SUM(total_biaya), 0) AS total_revenue FROM parking_calculations"
        ).fetchone()

        return render_template(
            "dashboard.html",
            calculations=calculations,
            total_calcs=stats["total_count"],
            total_revenue=format_rupiah(int(stats["total_revenue"])),
            search_query=search_query,
            vehicle_filter=vehicle_filter,
        )

    @app.route("/api/preview", methods=["POST"])
    @login_required
    def preview_calculation():
        """Simulator kalkulator biaya parkir (USER & ADMIN) tanpa mengubah database."""
        verify_csrf_token()
        data = request.get_json(silent=True) or {}
        try:
            calc = calculate_parking_bill_values(
                jenis_kendaraan=str(data.get("jenis_kendaraan", "Mobil")),
                jam_masuk=str(data.get("jam_masuk", "")),
                jam_keluar=str(data.get("jam_keluar", "")),
                lama_parkir_raw=data.get("lama_parkir"),
                tarif_raw=data.get("tarif_per_jam"),
            )
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        record_audit_log(
            username=session["username"],
            role=session["role"],
            action="PREVIEW_PARKING_CALC",
            target="/api/preview",
            status="SUCCESS",
            detail=f"Simulasi ({calc['jenis_kendaraan']}): {calc['detail_hitungan']}",
        )
        return jsonify({"ok": True, **calc}), 200

    @app.route("/calculations", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def create_calculation():
        """Hitung & simpan tagihan parkir ke SQLite (ADMIN only - Least Privilege)."""
        verify_csrf_token()
        plat_nomor = request.form.get("plat_nomor", "").strip().upper()[:20]
        if not plat_nomor:
            flash("Plat nomor kendaraan wajib diisi.", "danger")
            return redirect(url_for("dashboard"))

        note = request.form.get("note", "").strip()[:160]
        try:
            calc = calculate_parking_bill_values(
                jenis_kendaraan=request.form.get("jenis_kendaraan", "Mobil"),
                jam_masuk=request.form.get("jam_masuk", ""),
                jam_keluar=request.form.get("jam_keluar", ""),
                lama_parkir_raw=request.form.get("lama_parkir"),
                tarif_raw=request.form.get("tarif_per_jam"),
            )
        except ValueError as exc:
            flash(f"Perhitungan ditolak: {exc}", "danger")
            return redirect(url_for("dashboard"))

        now = _utc_now()
        db = get_db()
        db.execute(
            """
            INSERT INTO parking_calculations
            (plat_nomor, jenis_kendaraan, jam_masuk, jam_keluar, lama_parkir,
             tarif_per_jam, total_biaya, detail_hitungan, note, created_by, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plat_nomor,
                calc["jenis_kendaraan"],
                calc["jam_masuk"],
                calc["jam_keluar"],
                calc["lama_parkir"],
                calc["tarif_per_jam"],
                calc["total_biaya"],
                calc["detail_hitungan"],
                note,
                session["username"],
                now,
                now,
            ),
        )
        db.commit()

        record_audit_log(
            username=session["username"],
            role=session["role"],
            action="CREATE_PARKING_CALC",
            target="/calculations",
            status="SUCCESS",
            detail=f"Simpan {plat_nomor}: {calc['detail_hitungan']}",
        )
        flash(
            f"Tagihan parkir {plat_nomor} tersimpan: {calc['detail_hitungan']}",
            "success",
        )
        return redirect(url_for("dashboard"))

    @app.route("/calculations/<int:calc_id>/edit", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def update_calculation(calc_id: int):
        """Update lama parkir / catatan dan hitung ulang biaya parkir (ADMIN only)."""
        verify_csrf_token()
        db = get_db()
        existing = db.execute(
            "SELECT * FROM parking_calculations WHERE id = ?", (calc_id,)
        ).fetchone()
        if existing is None:
            flash("Data perhitungan parkir tidak ditemukan.", "warning")
            return redirect(url_for("dashboard"))

        note = request.form.get("note", existing["note"]).strip()[:160]
        lama_input = request.form.get("lama_parkir")
        try:
            calc = calculate_parking_bill_values(
                jenis_kendaraan=existing["jenis_kendaraan"],
                jam_masuk=existing["jam_masuk"],
                jam_keluar=existing["jam_keluar"],
                lama_parkir_raw=lama_input if lama_input else existing["lama_parkir"],
                tarif_raw=existing["tarif_per_jam"],
            )
        except ValueError as exc:
            flash(f"Pembaruan ditolak: {exc}", "danger")
            return redirect(url_for("dashboard"))

        db.execute(
            """
            UPDATE parking_calculations
            SET lama_parkir = ?, total_biaya = ?, detail_hitungan = ?, note = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                calc["lama_parkir"],
                calc["total_biaya"],
                calc["detail_hitungan"],
                note,
                _utc_now(),
                calc_id,
            ),
        )
        db.commit()

        record_audit_log(
            username=session["username"],
            role=session["role"],
            action="UPDATE_PARKING_CALC",
            target=f"/calculations/{calc_id}/edit",
            status="SUCCESS",
            detail=f"Update ID #{calc_id}: {calc['detail_hitungan']}",
        )
        flash(f"Data parkir #{calc_id} berhasil diperbarui ({calc['detail_hitungan']}).", "success")
        return redirect(url_for("dashboard"))

    @app.route("/calculations/<int:calc_id>/delete", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def delete_calculation(calc_id: int):
        """Delete a parking calculation record (ADMIN only)."""
        verify_csrf_token()
        db = get_db()
        existing = db.execute(
            "SELECT id, plat_nomor FROM parking_calculations WHERE id = ?", (calc_id,)
        ).fetchone()
        if existing is None:
            flash("Data perhitungan parkir tidak ditemukan.", "warning")
            return redirect(url_for("dashboard"))

        db.execute("DELETE FROM parking_calculations WHERE id = ?", (calc_id,))
        db.commit()

        record_audit_log(
            username=session["username"],
            role=session["role"],
            action="DELETE_PARKING_CALC",
            target=f"/calculations/{calc_id}/delete",
            status="SUCCESS",
            detail=f"Hapus riwayat parkir ID #{calc_id} ({existing['plat_nomor']})",
        )
        flash(f"Riwayat parkir #{calc_id} ({existing['plat_nomor']}) berhasil dihapus.", "info")
        return redirect(url_for("dashboard"))

    # -----------------------------------------------------------------------
    # REST API JSON Endpoints (matches Parking REST API style + RBAC)
    # -----------------------------------------------------------------------

    @app.route("/api/calculations", methods=["GET"])
    @login_required
    def api_list_calculations():
        """REST API Read parking calculations (USER & ADMIN)."""
        db = get_db()
        rows = db.execute(
            "SELECT * FROM parking_calculations ORDER BY id DESC"
        ).fetchall()
        return jsonify({"status": "success", "total": len(rows), "data": [dict(r) for r in rows]}), 200

    @app.route("/api/calculations", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def api_create_calculation():
        """REST API Calculate & save parking bill (ADMIN only)."""
        verify_csrf_token()
        data = request.get_json(silent=True) or {}
        plat_nomor = str(data.get("plat_nomor", "")).strip().upper()[:20]
        if not plat_nomor:
            return jsonify({"status": "error", "message": "Field 'plat_nomor' wajib diisi."}), 400
        note = str(data.get("note", "")).strip()[:160]

        try:
            calc = calculate_parking_bill_values(
                jenis_kendaraan=str(data.get("jenis_kendaraan", "Mobil")),
                jam_masuk=str(data.get("jam_masuk", "")),
                jam_keluar=str(data.get("jam_keluar", "")),
                lama_parkir_raw=data.get("lama_parkir"),
                tarif_raw=data.get("tarif_per_jam"),
            )
        except ValueError as exc:
            return jsonify({"status": "error", "message": str(exc)}), 400

        now = _utc_now()
        db = get_db()
        cursor = db.execute(
            """
            INSERT INTO parking_calculations
            (plat_nomor, jenis_kendaraan, jam_masuk, jam_keluar, lama_parkir,
             tarif_per_jam, total_biaya, detail_hitungan, note, created_by, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plat_nomor,
                calc["jenis_kendaraan"],
                calc["jam_masuk"],
                calc["jam_keluar"],
                calc["lama_parkir"],
                calc["tarif_per_jam"],
                calc["total_biaya"],
                calc["detail_hitungan"],
                note,
                session["username"],
                now,
                now,
            ),
        )
        db.commit()
        new_row = db.execute(
            "SELECT * FROM parking_calculations WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()
        record_audit_log(
            username=session["username"],
            role=session["role"],
            action="API_CREATE_PARKING_CALC",
            target="/api/calculations",
            status="SUCCESS",
            detail=f"API simpan {plat_nomor}: {calc['detail_hitungan']}",
        )
        return jsonify({"status": "success", "data": dict(new_row)}), 201

    @app.route("/api/calculations/<int:calc_id>", methods=["PUT"])
    @login_required
    @role_required("ADMIN")
    def api_update_calculation(calc_id: int):
        """REST API Update & recalculate parking bill (ADMIN only)."""
        verify_csrf_token()
        db = get_db()
        existing = db.execute(
            "SELECT * FROM parking_calculations WHERE id = ?", (calc_id,)
        ).fetchone()
        if existing is None:
            return jsonify({"status": "error", "message": "Data tidak ditemukan."}), 404

        data = request.get_json(silent=True) or {}
        note = str(data.get("note", existing["note"])).strip()[:160]
        try:
            calc = calculate_parking_bill_values(
                jenis_kendaraan=str(data.get("jenis_kendaraan", existing["jenis_kendaraan"])),
                jam_masuk=str(data.get("jam_masuk", existing["jam_masuk"])),
                jam_keluar=str(data.get("jam_keluar", existing["jam_keluar"])),
                lama_parkir_raw=data.get("lama_parkir", existing["lama_parkir"]),
                tarif_raw=data.get("tarif_per_jam", existing["tarif_per_jam"]),
            )
        except ValueError as exc:
            return jsonify({"status": "error", "message": str(exc)}), 400

        db.execute(
            """
            UPDATE parking_calculations
            SET jenis_kendaraan = ?, lama_parkir = ?, tarif_per_jam = ?,
                total_biaya = ?, detail_hitungan = ?, note = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                calc["jenis_kendaraan"],
                calc["lama_parkir"],
                calc["tarif_per_jam"],
                calc["total_biaya"],
                calc["detail_hitungan"],
                note,
                _utc_now(),
                calc_id,
            ),
        )
        db.commit()
        updated = db.execute(
            "SELECT * FROM parking_calculations WHERE id = ?", (calc_id,)
        ).fetchone()
        record_audit_log(
            username=session["username"],
            role=session["role"],
            action="API_UPDATE_PARKING_CALC",
            target=f"/api/calculations/{calc_id}",
            status="SUCCESS",
            detail=f"API update ID #{calc_id}: {calc['detail_hitungan']}",
        )
        return jsonify({"status": "success", "data": dict(updated)}), 200

    @app.route("/api/calculations/<int:calc_id>", methods=["DELETE"])
    @login_required
    @role_required("ADMIN")
    def api_delete_calculation(calc_id: int):
        """REST API Delete parking calculation (ADMIN only)."""
        verify_csrf_token()
        db = get_db()
        existing = db.execute(
            "SELECT id FROM parking_calculations WHERE id = ?", (calc_id,)
        ).fetchone()
        if existing is None:
            return jsonify({"status": "error", "message": "Data tidak ditemukan."}), 404
        db.execute("DELETE FROM parking_calculations WHERE id = ?", (calc_id,))
        db.commit()
        record_audit_log(
            username=session["username"],
            role=session["role"],
            action="API_DELETE_PARKING_CALC",
            target=f"/api/calculations/{calc_id}",
            status="SUCCESS",
            detail=f"API hapus ID #{calc_id}",
        )
        return jsonify({"status": "success", "deleted_id": calc_id}), 200

    @app.route("/admin")
    @login_required
    @role_required("ADMIN")
    def admin_panel():
        """Admin control panel: user roster, security audit logs, and data management."""
        db = get_db()
        users = db.execute(
            "SELECT id, username, role, created_at FROM users ORDER BY id ASC"
        ).fetchall()
        audit_logs = db.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50"
        ).fetchall()
        total_calcs = db.execute("SELECT COUNT(*) FROM parking_calculations").fetchone()[0]
        denied_count = db.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE status = 'DENIED'"
        ).fetchone()[0]
        failed_logins = db.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE action = 'LOGIN' AND status = 'FAILED'"
        ).fetchone()[0]

        record_audit_log(
            username=session["username"],
            role=session["role"],
            action="VIEW_ADMIN",
            target="/admin",
            status="SUCCESS",
            detail="Membuka panel administrator.",
        )

        return render_template(
            "admin.html",
            users=users,
            audit_logs=audit_logs,
            total_calcs=total_calcs,
            denied_count=denied_count,
            failed_logins=failed_logins,
        )

    @app.route("/admin/users", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def admin_create_user():
        """Create a new application user from Admin Panel."""
        verify_csrf_token()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "USER").upper()

        if len(username) < 3 or len(username) > 32 or not username.isalnum():
            flash("Username harus alfanumerik 3-32 karakter.", "danger")
            return redirect(url_for("admin_panel"))
        if len(password) < 8:
            flash("Password minimal 8 karakter (Password Policy).", "danger")
            return redirect(url_for("admin_panel"))
        if role not in ("ADMIN", "USER"):
            flash("Role tidak valid.", "danger")
            return redirect(url_for("admin_panel"))

        db = get_db()
        existing = db.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing:
            flash(f"Username '{username}' sudah terdaftar.", "warning")
            return redirect(url_for("admin_panel"))

        db.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, generate_password_hash(password), role, _utc_now()),
        )
        db.commit()

        record_audit_log(
            username=session["username"],
            role=session["role"],
            action="CREATE_USER",
            target="/admin/users",
            status="SUCCESS",
            detail=f"Membuat user baru '{username}' dengan role {role}.",
        )
        flash(f"User '{username}' ({role}) berhasil dibuat.", "success")
        return redirect(url_for("admin_panel"))

    @app.route("/admin/calculations/clear", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def admin_clear_calculations():
        """Clear all parking calculation history (ADMIN only)."""
        verify_csrf_token()
        db = get_db()
        db.execute("DELETE FROM parking_calculations")
        db.commit()

        record_audit_log(
            username=session["username"],
            role=session["role"],
            action="CLEAR_HISTORY",
            target="/admin/calculations/clear",
            status="SUCCESS",
            detail="Seluruh riwayat perhitungan parkir dibersihkan oleh admin.",
        )
        flash("Seluruh riwayat perhitungan parkir telah dihapus.", "info")
        return redirect(url_for("admin_panel"))


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "0.0.0.0")
    port = int(os.environ.get("FLASK_PORT", "5001"))
    app.run(host=host, port=port, debug=False)
