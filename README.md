# Secure Containerized Parking Fee Calculator

Aplikasi web & REST API **Kalkulator Biaya Parkir (Parking Fee Calculator)** berbasis **Python + Flask + SQLite** yang merupakan bagian modul kalkulator dari proyek **Layanan Parkir**, dikemas menjadi **Docker Container** dan diamankan sesuai tugas *Secure Containerized Application (Build → Containerize → Test → Secure → Document)*.

---

## Struktur Proyek

```text
calculator_app/
├── app.py                   # Aplikasi Flask (Auth, RBAC, Kalkulator Tarif Parkir, Audit Log)
├── requirements.txt         # Dependensi Python minimal
├── Dockerfile               # Image python:3.12-slim dengan non-root user (appuser)
├── docker-compose.yml       # Konfigurasi container, env_file, port 5002:5001, & volume data
├── .dockerignore            # Mengecualikan .env, cache, dan DB lokal dari Docker image
├── .gitignore               # Mengecualikan .env, *.db, dan __pycache__ dari Git
├── .env.example             # Template environment variable (tanpa secret hard-code)
├── JALANKAN_DOCKER.bat      # Skrip 1-klik build & jalankan Docker container
├── JALANKAN_CALCULATOR.bat  # Skrip 1-klik test & jalankan server lokal
├── test_security.py         # Pengujian otomatis 5 skenario keamanan & CRUD parkir
├── README.md                # Panduan & dokumentasi keamanan lengkap
├── templates/               # HTML templates (login, dashboard, admin, error, base)
└── static/                  # Stylesheet aplikasi
```

---

## Logika Kalkulator Parkir (Selaras Proyek Parkir)

- **Tarif Default per Jam**: `Mobil = Rp3.000`, `Motor = Rp2.000`, `Truk = Rp6.000`.
- **Perhitungan Durasi**: Otomatis menghitung selisih `jam_masuk` → `jam_keluar` dengan pembulatan ke atas (`math.ceil`, minimal 1 jam), atau input `lama_parkir` manual.
- **Rumus**: `total_biaya = lama_parkir × tarif_per_jam`.

### Endpoint Web & REST API (Diamankan RBAC)
- `GET /dashboard` — Dashboard & riwayat tagihan parkir (`USER` & `ADMIN`)
- `POST /api/preview` — Simulator hitung biaya parkir tanpa mengubah DB (`USER` & `ADMIN`)
- `GET /api/calculations` — REST API daftar perhitungan parkir (`USER` & `ADMIN`)
- `POST /api/calculations`, `PUT /api/calculations/<id>`, `DELETE /api/calculations/<id>` — REST API CRUD (`ADMIN` saja; `USER` → `403 ACCESS DENIED`)
- `GET /admin` — Panel admin, daftar user, dan Security Audit Log (`ADMIN` saja; `USER` → `403 ACCESS DENIED`)
- `GET /health` — Status layanan container (`200 OK`)

---

## Cara Menjalankan dengan Docker

1. **Menggunakan Docker Compose**:
   ```powershell
   docker compose up -d --build
   ```
2. **Atau klik ganda** `JALANKAN_DOCKER.bat` / jalankan manual:
   ```powershell
   docker build -t secure-calculator .
   docker run -d --name secure-calc-app -p 5002:5001 --env-file .env secure-calculator
   ```
3. **Verifikasi container & non-root user**:
   ```powershell
   docker images secure-calculator
   docker ps
   docker exec secure-calc-app id
   ```
4. Buka browser ke **`http://127.0.0.1:5002`**.

## Menjalankan Pengujian Keamanan

```powershell
python test_security.py
```

---

## Security Assessment (Identifikasi Potensi Risiko)

| No. | Temuan | Risiko | Penjelasan pada Aplikasi Kalkulator Parkir |
| --- | --- | --- | --- |
| 1 | Tidak ada authentication | User tidak teridentifikasi | Siapa pun dapat mengakses kalkulator parkir dan melihat/mengubah tagihan parkir. |
| 2 | Semua user memiliki akses sama | Excessive privilege | Petugas/user biasa bisa mengubah tarif, mengubah jam parkir, atau menghapus riwayat tagihan. |
| 3 | Password/secret ditulis di source code | Credential leakage | Password admin atau `SECRET_KEY` yang di-hardcode bocor jika kode diunggah ke GitHub/image. |
| 4 | Container berjalan sebagai root | Privilege escalation | Jika aplikasi dieksploitasi, penyerang memperoleh hak akses `root` di dalam container. |
| 5 | Validasi input & SQL tanpa parameter | Input tampering / SQLi | Input jam, tarif negatif, atau query SQL raw berisiko merusak tagihan parkir dan database. |

---

## Security Audit Matrix

| No. | Asset | Threat | Vulnerability | Risk | Security Control | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | User Account | Credential theft | Password lemah / plaintext | High | Werkzeug password hashing & kebijakan min. 8 karakter | Fixed |
| 2 | Database (`calculator.db`) | Unauthorized access & SQLi | Tidak ada authorization & query raw | High | RBAC (`ADMIN` vs `USER`), Least Privilege, & parameterized SQLite queries | Fixed |
| 3 | Source Code (`app.py`) | Secret leakage | Password & key hard-code | High | Environment variables + `.dockerignore` & `.gitignore` | Fixed |
| 4 | Docker Container | Privilege escalation | Container berjalan sebagai `root` | Medium | Non-root user (`appuser`, UID 10001) & `python:3.12-slim` | Fixed |
| 5 | REST API (`/api/calculations`) | Unauthorized operation | Access control lemah | High | Authorization (`@role_required`), validasi tarif/jam, CSRF token, & headers | Fixed |

---

## Pengujian Keamanan (5 Test Wajib)

1. **Test 1 — Login Valid**: Login dengan username & password `ADMIN` atau `USER` yang benar → berhasil masuk `/dashboard` dan tercatat `LOGIN SUCCESS`.
2. **Test 2 — Password Salah**: Login dengan username benar + password salah → ditolak (`401`) dan tercatat `LOGIN FAILED`.
3. **Test 3 — User Mengakses Halaman Admin**: Login sebagai `USER` lalu mengakses `/admin` atau endpoint mutasi data/API → ditolak (`403 — ACCESS DENIED`) dan tercatat `ACCESS_ATTEMPT DENIED`.
4. **Test 4 — Secret Management**: Kredensial & `FLASK_SECRET_KEY` dibaca dari environment variable (`os.environ.get`), tanpa hard-code di `app.py`, dan `.env` dikecualikan lewat `.dockerignore`.
5. **Test 5 — Container Security**: `Dockerfile` memakai `python:3.12-slim`, `USER appuser` (`uid=10001`), dan `.dockerignore` mengecualikan `.env` serta `*.db`.

---

## Zero Trust Mini Analysis

Prinsip **"Never Trust, Always Verify"** diterapkan pada alur:

```text
User → Authentication (Hash + CSRF) → Authorization (RBAC) → Least Privilege (USER View / ADMIN CRUD, Container non-root) → Application (Validasi Tarif/Jam + Security Headers) → Database + Audit Logs
```

- **Authentication**: Setiap akses halaman dan API terproteksi wajib memiliki sesi terautentikasi dan CSRF token.
- **Authorization**: Setiap endpoint sensitif memverifikasi `role` secara eksplisit (`@role_required("ADMIN")`).
- **Least Privilege**: `USER` hanya melihat riwayat parkir & simulasi preview; `ADMIN` mengelola CRUD tagihan & akun; container berjalan sebagai `appuser` (non-root).
- **Verification**: Input jenis kendaraan, jam masuk/keluar, lama parkir, dan tarif divalidasi ketat sebelum dihitung dan disimpan via parameterized SQL.
- **Monitoring / Logging**: Seluruh login sukses/gagal, perubahan tagihan parkir, dan percobaan `403 DENIED` dicatat ke `audit_logs`.

---

## Jawaban Pertanyaan Analisis

1. **Perbedaan Authentication dan Authorization**: *Authentication* memverifikasi identitas pada `/login` (username + hash password), sedangkan *Authorization* membatasi hak akses fitur kalkulator parkir berdasarkan role (`ADMIN` vs `USER`) via `@role_required`.
2. **Mengapa butuh RBAC**: Memisahkan hak baca/simulasi (`USER`) dari hak simpan, ubah tarif/lama parkir, hapus riwayat, dan kelola akun (`ADMIN`).
3. **Risiko jika semua user jadi administrator**: *Excessive privilege* — user biasa bisa mengubah nominal tagihan parkir, menghapus riwayat transaksi, melihat audit log, atau membuat akun admin baru.
4. **Risiko password hard-code di source code**: *Credential leakage* jika kode diunggah ke GitHub atau masuk ke Docker image.
5. **Risiko container berjalan sebagai root**: Mempermudah *privilege escalation* dan akses penuh sistem container bila aplikasi tereksploitasi.
6. **Asset terpenting**: Tabel `users`, database `calculator.db` (riwayat tagihan parkir), `app.py`, secret di `.env`, serta Docker image/container.
7. **Minimal tiga threat**: *Credential theft / brute force*, *Unauthorized access / privilege escalation*, serta *Billing tampering / SQL Injection*.
8. **Minimal tiga vulnerability sebelum hardening**: Tanpa autentikasi/RBAC, secret hard-code, validasi input tarif/API lemah, dan container `root`.
9. **Bagaimana security control mengurangi risiko**: Hashing menutup kebocoran password plaintext, RBAC memblokir akses ilegal (`403`), env var mencegah kebocoran secret, validasi server-side mencegah manipulasi tarif/jam, dan `appuser` membatasi hak container.
10. **Penerapan Zero Trust**: Verifikasi login & CSRF di setiap aksi, pemeriksaan RBAC per endpoint, hak minimum di aplikasi & container, validasi input ketat, serta audit logging.
