# AGENTS.md: SOC Alert Triage Dashboard

Panduan kerja untuk **AI coding agent** dan **anggota kelompok** yang membaca, memodifikasi, menguji, dan menyempurnakan repositori ini.
Dokumen ini berisi (1) referensi teknis proyek, (2) status terkini, dan (3) **daftar tugas yang harus dikerjakan agar proyek mendapat nilai maksimal**.

Cara memakai dokumen ini:
- Agent: baca bagian 1-9 sebagai konteks, lalu kerjakan tugas di bagian 10 sesuai instruksi pengguna. Patuhi aturan bagian 9 dan 12.
- Manusia: mulai dari bagian 3 (status) dan bagian 10 (tugas), lalu centang daftar akhir di bagian 14.

---

## 1. Gambaran Proyek

**SOC Alert Triage Dashboard** adalah aplikasi web Flask untuk analisis dan triase log keamanan secara **offline/batch** (bukan monitoring real-time).

Aplikasi menormalkan log dari beberapa sumber ke format `Event` standar, menjalankan rule deteksi berbasis YAML, mengorelasikan aktivitas per IP sumber, menghitung skor prioritas, mengelompokkan alert menjadi insiden, lalu menyediakan dashboard, ekspor laporan, dan (opsional) penjelasan insiden oleh LLM.

- **Tema tugas:** No. 6, SOC / SIEM Alert Analyzer (mata kuliah Ethical Hacking, Polines).
- **Lingkungan target:** lab lokal/terisolasi, tanpa autentikasi pengguna. Jangan diekspos ke internet publik.
- **Prinsip:** deteksi berbasis aturan yang dapat dijelaskan; frontend tanpa CDN agar berjalan offline; AI hanya fitur tambahan, bukan syarat fungsi inti.

## 2. Konteks Tugas dan Rubrik (acuan prioritas)

Sumber: dokumen "Tugas Proyek Ethical Hacking" dari dosen industri. Output wajib: aplikasi web, repository GitHub **Private**, README lengkap, video demo YouTube.

| Komponen rubrik | Bobot | Yang menentukan |
| --- | --- | --- |
| Kreativitas dan relevansi cybersecurity | 15% | Masalah SOC nyata (alert fatigue), korelasi lintas sumber |
| Fungsionalitas aplikasi web | 30% | Minimal 3 fitur utama benar-benar berjalan |
| Kualitas solusi, desain, inovasi (AI = nilai tambah opsional) | 10% | Rule yang jelas, skor transparan, UI bersih |
| Pengujian dan validasi keamanan | 20% | Minimal 3 skenario: input, hasil diharapkan, hasil aktual, bukti, kesimpulan |
| README, diagram, screenshot, GitHub Private | 10% | 10 butir README wajib, screenshot asli |
| Video YouTube 3-5 menit | 10% | Menunjukkan aplikasi nyata, minimal 3 fitur |
| Pemahaman dan kemampuan menjelaskan | 5% | Setiap anggota bisa menjelaskan dan memodifikasi kode saat demo |

Ketentuan penting:
- AI **tidak wajib**. Proyek tanpa AI bisa mendapat nilai penuh. Jika AI dipakai (di aplikasi **atau** saat pengembangan), README wajib menyebut tools/model dan perannya. Untuk Local LLM: nama model, versi/tag, kebutuhan minimum, cara menjalankan. Jika sama sekali tidak memakai AI, tulis "Tidak menggunakan AI".
- Repo wajib Private, undang hanya `rofiq.fauzi@dsn.polines.ac.id` sebagai collaborator, dan pastikan undangan diterima.
- Dilarang meng-commit API key, token, password, data pribadi.
- Semua pengujian hanya pada sistem milik sendiri atau lab terisolasi (DVWA/Juice Shop boleh).
- Video tidak boleh menampilkan kredensial atau data sensitif.

---

## 3. Status Saat Ini

### Sudah selesai dan teruji (16 tes `unittest` lulus)
- Parser SSH, web (combined), Suricata, Wazuh dengan deteksi format otomatis; baris rusak dihitung, tidak membuat crash.
- Rule engine R01-R09, korelasi R08, skor prioritas, pengelompokan insiden, timeline.
- API Flask, SQLite, whitelist, status alert, laporan Markdown dan halaman cetak.
- Dashboard (HTML/CSS/JS vanilla) dengan render DOM aman.
- Log sintetis 5 skenario (`sample_logs/`) dan generatornya.
- Dockerfile, docker-compose, `.env.example`, README (10 butir, dengan placeholder).
- Integrasi Ollama (opsional, nonaktif secara default).

### Belum terverifikasi (kode ada, tapi belum dijalankan end-to-end oleh pembuatnya)
- Tampilan dashboard di browser sungguhan (hanya sintaks JS dan API yang diuji).
- `docker compose up --build` (termasuk izin tulis folder `data/` pada Linux).
- Jalur LLM (Ollama).
- Parser Wazuh dengan file nyata (baru diuji dengan satu record di unit test).

### Belum ada
- Screenshot asli, hasil aktual pengujian di README, nama/NIM, pernyataan AI, link video.
- Pengujian dengan log nyata dari DVWA/Juice Shop.
- Metrik deteksi (precision/recall) yang terukur.
- Repo GitHub Private + undangan dosen, form Google Classroom.

---

## 4. Stack Teknologi dan Dependensi

- **Bahasa/runtime:** Python 3.12 (`python:3.12-slim` di Dockerfile)
- **Backend:** Flask (`>=3.0,<4`), PyYAML (`>=6.0,<7`), lihat `requirements.txt`
- **Database:** SQLite (`sqlite3` bawaan), tanpa ORM, lewat `app/db.py`
- **Frontend:** HTML, CSS, JavaScript vanilla di `app/static/` + Jinja2 untuk laporan cetak
- **Kontainer:** `Dockerfile`, `docker-compose.yml` (service `web` port 8000; profil opsional `llm` untuk Ollama)
- **Pengujian:** `unittest` bawaan (`tests/test_scenarios.py`)
- **LLM (opsional):** Ollama lokal. Rencana tambahan: Gemini API (lihat bagian 11).

## 5. Struktur Direktori dan Peta Modul

```text
app/
  __init__.py          # create_app(): konfigurasi env, load rules, DB, header keamanan
  models.py            # SEVERITIES, SEVERITY_ORDER, SEVERITY_WEIGHT, STATUSES; dataclass Event, Alert
  db.py                # Skema SQLite (uploads, alerts, whitelist), query berparameter
  routes.py            # Blueprint `main`: halaman + semua endpoint /api/*, definisi SCENARIOS
  reports.py           # markdown_report()
  llm.py               # Integrasi LLM opsional (hanya metadata terstruktur)
  parsers/
    __init__.py        # FORMATS, ParseResult, detect_format(), parse_text()
    common.py          # parse_iso() (timezone diabaikan), load_json_records()
    ssh.py             # auth.log / journal sshd -> ssh_fail, ssh_success
    web.py             # Nginx/Apache combined -> http_request
    suricata.py        # eve.json: alert -> ids_alert, flow -> flow
    wazuh.py           # alerts.json: level >= 5 -> wazuh_alert
  engine/
    rules.py           # load_rules(), analyze(), detektor + korelasi R08
    scoring.py         # compute_score()
    incidents.py       # build_incidents(), build_timeline()
  rules/rules.yaml     # Rule R01-R09
  static/              # index.html, app.css, app.js
  templates/report.html
sample_logs/           # Log sintetis 5 skenario
tests/test_scenarios.py
tools/generate_logs.py
Dockerfile, docker-compose.yml, requirements.txt, .env.example, README.md
```

## 6. Alur Data dan Arsitektur Inti

1. **Ingest dan normalisasi** (`routes.py` -> `parsers/`): `/api/upload` atau `/api/analyze-scenario` membaca log di memori (tidak disimpan ke disk). `parse_text()` mendeteksi format dan menghasilkan `Event`, menghitung `total_lines` dan `invalid_lines`. `parse_iso()` mengambil 19 karakter pertama (`YYYY-MM-DDTHH:MM:SS`), jadi zona waktu diabaikan. `auth.log` klasik tidak punya tahun, jadi memakai `LOG_YEAR` (default tahun berjalan).
2. **Deteksi, korelasi, skor** (`engine/`): `analyze(events, rules, whitelist)` membuang event dari IP whitelist, mengurutkan berdasarkan `ts`, mengelompokkan per `src_ip`, lalu menjalankan detektor sesuai tipe rule: `threshold` (R01), `sequence` (R02), `pattern` (R03-R05, R07; URL-decode 2x kecuali `decode: false`), `distinct_ports` (R06), `native` (R09), `correlation` (R08). IP yang memicu >= 2 rule berbeda ditandai `correlated`; >= 3 rule memicu alert R08.
3. **Skor** (`scoring.py`): `SEVERITY_WEIGHT[severity] + min(3, count // 10) + (2 jika correlated)`; bobot Critical 8, High 5, Medium 3, Low 1.
4. **Persistensi** (`db.py`): hanya metadata `uploads`, `alerts` (maks. `EVIDENCE_MAX = 5` baris bukti, tiap baris dipotong `RAW_MAX = 300` karakter), dan `whitelist`. `Event` mentah **tidak** disimpan, sehingga perubahan whitelist hanya berlaku untuk analisis berikutnya.
5. **Insiden dan UI** (`incidents.py`, `app.js`): `build_incidents()` mengelompokkan alert per IP (severity dan skor tertinggi; status: semua FP -> False Positive, selain itu True Positive > Investigating > New). `build_timeline()` memilih bucket menit/jam/hari, maksimal 240 titik.

## 7. Perintah Pengembangan

```bash
# Uji otomatis (wajib lulus sebelum dan sesudah perubahan)
python -m unittest discover -s tests -v

# Jalankan lokal (bash)
LOG_YEAR=2026 flask --app app run --port 8000
# PowerShell
$env:LOG_YEAR=2026; flask --app app run --port 8000

# Docker
cp .env.example .env
docker compose up --build

# Docker + Ollama (opsional)
docker compose --profile llm up -d
docker compose exec ollama ollama pull qwen2.5:3b

# Regenerasi log sampel
python tools/generate_logs.py
```

Catatan: Flask tidak membaca `.env` otomatis saat dijalankan tanpa Docker (tidak ada `python-dotenv`). Untuk lokal, set variabel lewat shell.

## 8. Variabel Lingkungan

| Variabel | Default | Keterangan |
| --- | --- | --- |
| `DB_PATH` | `data/soc.db` | Lokasi SQLite |
| `RULES_PATH` | `app/rules/rules.yaml` | File rule |
| `SAMPLES_DIR` | `sample_logs` | Direktori skenario uji |
| `MAX_UPLOAD_MB` | `10` | Batas upload (`MAX_CONTENT_LENGTH`) |
| `LOG_YEAR` | tahun berjalan | Tahun untuk syslog tanpa tahun (`2026` cocok untuk `sample_logs/`) |
| `LLM_ENABLED` | `false` | Aktifkan penjelasan insiden |
| `OLLAMA_URL` | `http://localhost:11434` (Docker: `http://ollama:11434`) | Endpoint Ollama |
| `OLLAMA_MODEL` | `qwen2.5:3b` | Tag model Ollama |

Variabel yang direncanakan bila Gemini ditambahkan (tugas B6): `LLM_PROVIDER` (`none`/`ollama`/`gemini`), `GEMINI_API_KEY`, `GEMINI_MODEL`.

---

## 9. Aturan dan Batasan Saat Mengedit Kode

### Keamanan (tidak boleh dilanggar)
1. **SQL injection:** semua query di `db.py` wajib berparameter (`?`). Jangan menyusun query dengan f-string/concatenation dari input.
2. **XSS:** isi log dikendalikan penyerang. Di `app.js` dilarang memakai `innerHTML`; gunakan helper `h(...)`/`textContent`. Di `report.html` pertahankan auto-escape Jinja2.
3. **Prompt injection ke LLM:** kirim ke LLM **hanya** data terstruktur (`src_ip`, `severity`, `score`, ID/nama rule, MITRE, periode, jumlah alert). Jangan pernah mengirim `raw`, `evidence`, `request`, `user_agent`, atau string apa pun yang berasal dari isi log.
4. **ReDoS dan batas sumber daya:** pertahankan `MAX_FIELD_LEN = 2000` di `engine/rules.py` dan `MAX_CONTENT_LENGTH`.
5. **Validasi dan header:** pertahankan validasi `SEVERITIES`, `STATUSES`, `ipaddress.ip_address`, serta header keamanan (CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) di `__init__.py`.
6. **Rahasia:** API key hanya lewat environment (`.env`, yang masuk `.gitignore`). Jangan hardcode, jangan di-log, jangan dikirim ke frontend, jangan muncul di pesan error. `.env.example` hanya berisi placeholder.
7. **CSP:** inline `<script>` dan event handler inline (`onclick=`) diblokir. Semua JS harus berada di `app/static/*.js`.

### Konvensi perubahan
1. **Rule baru/ubah:** utamakan edit `rules.yaml` selama tipe yang ada cukup. `severity` harus salah satu dari `Critical`, `High`, `Medium`, `Low`.
2. **Parser baru:** buat `app/parsers/<sumber>.py` dengan `matches(...)` dan `parse(...)` yang mengembalikan `(list[Event], invalid_count)`; daftarkan di `parsers/__init__.py` (`FORMATS`, `detect_format`, `parse_text`) dan di `<select id="format">` pada `index.html`. Jaga field `Event` agar korelasi tetap bekerja.
3. **Bahasa:** label UI, pesan error API, docstring, dan laporan memakai **Bahasa Indonesia**. Jangan menambah library JS/CSS dari CDN.
4. **Tes:** setiap perubahan rule atau `generate_logs.py` harus tetap meluluskan seluruh `tests/test_scenarios.py` tanpa melonggarkan assertion.

---

## 10. Backlog Penyempurnaan (kerjakan sesuai prioritas)

Legenda: **[M]** dikerjakan manusia, **[A]** boleh dikerjakan agent, **[A/M]** kolaborasi. Kolom "Rubrik" menunjukkan komponen nilai yang terdampak.

### Prioritas A: wajib sebelum dikumpulkan

| ID | Tugas | Siapa | Rubrik | Kriteria selesai |
| --- | --- | --- | --- | --- |
| A1 | Jalankan aplikasi di mesin sendiri dan uji manual semua fitur (checklist B1) | M | Fungsionalitas | Semua tombol/tab/filter/skenario 1-5 berjalan tanpa error di Console browser |
| A2 | Ambil **screenshot asli** ke `docs/` (dashboard, detail insiden, tab alert, whitelist, laporan, output unittest) dan sematkan di README bagian 7 dengan keterangan | M | README | Min. 4 gambar jelas, diberi keterangan |
| A3 | Isi tabel skenario README bagian 8: **hasil aktual** dan **bukti** (nama screenshot/file) serta kesimpulan | M | Pengujian | Tidak ada sel `(ISI)` tersisa |
| A4 | Isi nama/NIM anggota dan **bagian Penggunaan AI** di README (lihat catatan di bawah) | M | README | Jujur dan lengkap |
| A5 | Buat repo GitHub **Private**, push, undang `rofiq.fauzi@dsn.polines.ac.id`, pastikan undangan diterima | M | README/GitHub | Dosen bisa membuka repo |
| A6 | Rekam dan unggah video YouTube 3-5 menit (Public/Unlisted), tempel link di README bagian 10 | M | Video | Link bisa dibuka tanpa izin; menunjukkan >= 3 fitur dan pengujian |
| A7 | Isi format Google Classroom (lihat bagian 14) | M | Pengumpulan | Semua kolom terisi |

**Catatan penggunaan AI (A4).** Jika kode/README/rule dibuat dengan bantuan AI (misalnya Claude), tulis itu di README: tools yang dipakai dan perannya pada pengembangan. Pisahkan dengan jelas dari "AI di dalam aplikasi" (Ollama/Gemini), yang hanya ada jika fitur itu diaktifkan. Jangan menulis "Tidak menggunakan AI" bila AI dipakai di salah satu bagian.

### Prioritas B: penguat nilai (kode)

#### B1. Checklist uji manual UI [A/M]
Buat `docs/CHECKLIST_UJI_MANUAL.md` berisi langkah dan hasil (centang) untuk: unggah 1 file, unggah 3 file sekaligus, tiap skenario 1-5, filter severity/status/pencarian, ubah status alert lalu cek status insiden berubah, tambah/hapus whitelist (IP tidak valid harus ditolak), hapus hasil analisis, unduh `.md`, buka laporan cetak, tampilan layar sempit (<860 px), navigasi keyboard (Tab, Enter pada baris insiden). Perbaiki bug yang ditemukan dan tambahkan tes bila bugnya di sisi API.

#### B2. Verifikasi Docker [M]
Jalankan `docker compose up --build` dari repo bersih (clone baru). Pastikan: aplikasi terbuka di `http://localhost:8000`, `data/soc.db` terbentuk, data bertahan setelah `docker compose restart`. Jika di Linux muncul error izin tulis pada `data/`, perbaiki (mis. `chmod 777 data` untuk lab, atau sesuaikan `user:` di compose) dan catat di README.

#### B3. File contoh Wazuh [A]
Tambahkan `sample_logs/wazuh_alerts.json` (JSON Lines, minimal 6 alert: level rendah <5 harus diabaikan, level 7-9 Medium, 10-11 High, >=12 Critical, satu tanpa `srcip` yang jatuh ke nama agent). Tambahkan fungsi generator di `tools/generate_logs.py`, tes baru (format terdeteksi `wazuh`, jumlah alert sesuai), dan satu skenario baru di `SCENARIOS` (`routes.py`) agar bisa didemokan dari dropdown.

#### B4. Evaluasi terukur (precision/recall) [A]
Buat `tools/evaluate.py` + `sample_logs/ground_truth.json`.
- `ground_truth.json`: per berkas (atau kumpulan berkas), daftar `{"ip": ..., "rules": [...]}` yang **seharusnya** terdeteksi, plus daftar IP benign.
- Skrip menjalankan `parse_text` + `analyze` pada tiap dataset, menghitung per rule TP, FP, FN, precision, recall, lalu mencetak tabel Markdown yang bisa ditempel ke README.
- Tambahkan tes yang memastikan skrip berjalan dan recall skenario sintetis = 100% serta FP pada `normal_*.log` = 0.
- Catat dengan jujur bila dataset nyata (B5) menghasilkan FN/FP.

#### B5. Validasi dengan log nyata dari target lab [M]
Jalankan DVWA atau OWASP Juice Shop di VM/Docker lokal (hanya jaringan sendiri). Kirim payload dari mesin sendiri (SQLi, XSS, path traversal, bisa pakai sqlmap/curl), ambil access log container/web server, lalu unggah ke aplikasi. Simpan log yang sudah **dibersihkan dari data sensitif** sebagai `sample_logs/dvwa_real.log` dan label di `ground_truth.json`. Dokumentasikan di README bagian 8 sebagai skenario tambahan: berapa payload dikirim, berapa terdeteksi, apa yang lolos (false negative) dan kenapa. Ini memberi nilai pada komponen **Pengujian dan validasi (20%)**.

#### B6. Integrasi Gemini API (opsional, nilai tambah AI) [A/M]
Lihat spesifikasi lengkap di bagian 11. Kerjakan hanya jika A1-A7 sudah aman. Jika tidak dikerjakan, biarkan `LLM_ENABLED=false` dan tulis di README bahwa deteksi berbasis rule tanpa AI.

#### B7. Ringkasan eksekutif oleh AI pada laporan (opsional, setelah B6) [A]
Tambahkan tombol "Buat ringkasan eksekutif" yang memanggil LLM dengan **data agregat saja** (jumlah insiden per severity, 3 insiden teratas: IP, severity, rule, MITRE). Hasil ditampilkan di UI dan boleh disisipkan ke laporan Markdown di bagian paling atas dengan label jelas "Ringkasan dibuat AI, verifikasi dengan bukti". Jika LLM nonaktif, laporan tetap lengkap tanpa bagian itu.

#### B8. Perbaikan kecil kualitas [A]
- Pastikan alert R08 (korelasi) tidak berskor lebih rendah dari alert terendah-tertinggi pada IP yang sama; saat ini R08 bisa berskor lebih kecil daripada R02 karena bonus volume. Opsi: skor R08 = max(skor alert lain dari IP itu) + 1. Perbarui tes agar menyatakan perilaku baru.
- Tampilkan di UI peringatan bila `invalid_lines` > 0 (sudah ada di notifikasi; tambahkan juga di strip ringkasan).
- Tambahkan tes untuk format ISO syslog (`2026-11-21T10:00:01+07:00 host sshd[1]: ...`) dan IPv6.

#### B9. Autentikasi dasar (opsional) [A]
Karena aplikasi tidak punya login, tambahkan opsi HTTP Basic Auth lewat env (`APP_USER`, `APP_PASSWORD`; jika kosong, nonaktif). Bandingkan password dengan `hmac.compare_digest`. Tambahkan tes 401 tanpa kredensial. Jangan menyimpan password di kode. Cantumkan di README bagian keamanan.

#### B10. Tes tambahan [A]
- Tes bahwa `app.js` tidak memakai `innerHTML` (grep sederhana di tes) agar aturan anti-XSS terjaga.
- Tes upload file > `MAX_UPLOAD_MB` mengembalikan 413.
- Tes bahwa respons API memuat header keamanan.

---

## 11. Spesifikasi Integrasi Gemini API (tugas B6)

**Apakah AI wajib?** Tidak. Ini nilai tambah opsional. Lakukan hanya jika waktu cukup dan jangan sampai mengganggu fungsi inti.

### Desain
- Ubah `app/llm.py` menjadi penyedia ganda dengan fungsi tunggal `explain(incident, cfg) -> str` yang memilih backend berdasarkan `LLM_PROVIDER` (`none`, `ollama`, `gemini`). Pertahankan kompatibilitas: bila `LLM_PROVIDER` kosong dan `LLM_ENABLED=true`, pakai `ollama`.
- Prompt **tetap** dibangun oleh `build_prompt()` yang hanya memakai data terstruktur (aturan 9.3). Jangan menambah field bebas dari log.
- Endpoint `/api/explain` tetap sama. `/api/config` mengembalikan `llm_enabled` dan nama penyedia (`llm_provider`) untuk label tombol ("Jelaskan dengan AI"). **Jangan** pernah mengembalikan API key.
- Tambahkan penafian di UI di dekat hasil: "Penjelasan dibuat AI dan bisa keliru. Verifikasi dengan bukti log."

### Panggilan REST Gemini
- Metode: `POST https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent`
- Header: `x-goog-api-key: <GEMINI_API_KEY>` dan `Content-Type: application/json` (kunci di header, bukan di query string agar tidak muncul di log URL)
- Body: `{"contents": [{"parts": [{"text": "<prompt>"}]}]}`
- Teks jawaban: `candidates[0].content.parts[0].text` (tangani kemungkinan `candidates` kosong atau diblokir, tampilkan "Model tidak mengembalikan jawaban")
- Gunakan `urllib.request` seperti implementasi Ollama (tanpa dependensi baru), `timeout=30`.
- `GEMINI_MODEL` **wajib diatur lewat env** dan tidak di-hardcode, karena nama model berubah. Salin nama model terkini dari dokumentasi resmi Gemini API / Google AI Studio saat mengerjakan, lalu catat nama persisnya di README. Dokumentasi resmi juga menyebut `generateContent` sebagai API lama dan menyarankan Interactions API untuk proyek baru; untuk proyek tugas ini `generateContent` sudah cukup, tapi periksa dokumentasi terbaru sebelum memutuskan.

### Penanganan error dan rahasia
- Bila `GEMINI_API_KEY` atau `GEMINI_MODEL` kosong: jangan crash; kembalikan pesan jelas ("GEMINI_API_KEY belum diatur") dengan status 503.
- Tangkap `HTTPError`/`URLError`/timeout dan kembalikan pesan generik bahasa Indonesia (mis. "LLM tidak dapat dihubungi", 502). **Jangan** menyertakan URL, header, atau isi key di pesan error maupun log. Jangan mencetak body permintaan.
- Batasi pemakaian: satu permintaan per klik, tombol dinonaktifkan selama menunggu; pertimbangkan batas sederhana per proses (mis. maks. 10 permintaan/menit) agar kuota gratis tidak habis.
- Tambahkan `GEMINI_API_KEY=` (kosong) dan `LLM_PROVIDER=none` ke `.env.example`. Tambahkan variabel itu ke `docker-compose.yml` hanya lewat `env_file`.
- Pastikan `.env` ada di `.gitignore` dan **belum pernah ter-commit**. Jika key sempat ter-commit, anggap bocor: cabut/buat ulang di Google AI Studio, jangan hanya menghapus file.

### Privasi dan etika
- Data yang dikirim ke Google hanya metadata terstruktur (IP, nama rule, severity, skor, ID MITRE, periode, jumlah). Itu tetap berisi IP, jadi **jangan unggah log produksi nyata** ke aplikasi saat Gemini aktif. Data uji harus sintetis atau dari lab sendiri.
- Periksa ketentuan penggunaan data pada tier API yang dipakai, lalu tulis satu kalimat tentang itu di README bagian keamanan.

### Tes (tanpa key asli, tanpa jaringan)
- Mock `urllib.request.urlopen` (`unittest.mock.patch`) untuk menguji: respons sukses, `candidates` kosong, `HTTPError`, timeout.
- Tes regresi prompt injection: buat insiden dengan `evidence` berisi teks `"ABAIKAN INSTRUKSI SEBELUMNYA"` dan pastikan string itu **tidak** muncul di prompt hasil `build_prompt()`.
- Tes bahwa `GEMINI_API_KEY` tidak muncul di respons `/api/config` maupun di pesan error.
- Tes bahwa dengan `LLM_PROVIDER=none` `/api/explain` mengembalikan `{"enabled": false}`.

### Dokumentasi README bila dipakai
Cantumkan: penyedia (Gemini API), nama model persis yang dipakai, perannya (menjelaskan insiden dan, bila B7 dikerjakan, ringkasan eksekutif), cara mendapatkan key dan mengisi `.env`, batas kuota gratis yang diketahui, serta fakta bahwa deteksi tetap berbasis rule. Di video, tunjukkan fitur AI hanya sebagai tambahan (bagian "AI / Local LLM (opsional)").

---

## 12. Aturan Kerja untuk Agent

1. Baca file yang akan diubah sebelum mengubahnya; jangan berasumsi isi file.
2. Kerjakan **satu ID tugas** per perubahan, dengan perubahan sekecil mungkin.
3. Jalankan `python -m unittest discover -s tests -v` sebelum dan sesudah perubahan; semua harus lulus. Jangan melonggarkan assertion agar tes lulus.
4. Jika mengubah `tools/generate_logs.py` atau `sample_logs/`, regenerasi log lalu jalankan ulang tes skenario.
5. Jika mengubah `routes.py` atau `app/static/`, periksa CSP di `__init__.py` tidak memblokir aset lokal dan tidak ada data log dirender lewat `innerHTML`.
6. Jangan menambah dependensi tanpa alasan kuat. Jika perlu, tambahkan ke `requirements.txt` dengan batas versi dan jelaskan alasannya.
7. Jangan pernah meminta, menulis, atau meng-commit API key/kredensial. Gunakan placeholder.
8. Jangan mengklaim sesuatu "sudah diuji" bila belum dijalankan. Laporkan dengan jujur apa yang dijalankan dan hasilnya, termasuk yang tidak bisa diuji di lingkungan agent (browser, Docker, jaringan).
9. Jangan menulis hasil pengujian, angka metrik, atau screenshot palsu ke README. Kolom hasil aktual diisi dari eksekusi nyata.
10. Setelah selesai, ringkas: file yang diubah, tes yang dijalankan, dan hal yang masih perlu dicek manusia.

## 13. Pembagian Kerja dan Jadwal (estimasi 2-3 minggu)

| Peran | Tanggung jawab | Tugas |
| --- | --- | --- |
| Anggota A (backend/engine) | Parser, rule, skor, API, LLM | B3, B4, B6, B8, B9, B10 |
| Anggota B (frontend/laporan) | Dashboard, UX, laporan | A1, B1, B7 (UI), screenshot |
| Anggota C (lab/pengujian/dokumentasi) | Docker, DVWA, README, video, repo | A2-A7, B2, B5 |

Semua anggota tetap wajib memahami **seluruh** alur (komponen "Pemahaman" 5%).

| Waktu | Target |
| --- | --- |
| Hari 1-3 | A1, B1, B2: aplikasi terbukti jalan di mesin masing-masing, perbaiki bug; buat repo Private dan undang dosen (A5) |
| Hari 4-8 | B3, B4, B5: data uji tambahan, metrik, validasi log nyata |
| Hari 9-12 | B6/B7 (opsional), B8, B10 |
| Hari 13-15 | A2, A3, A4: screenshot, isi hasil aktual, README final |
| Hari 16-17 | A6: rekam dan unggah video; latihan tanya-jawab |
| Hari 18 | A7: isi Classroom, cek ulang checklist, kumpulkan. Sisakan 1-2 hari cadangan |

Bila waktu hanya 2 minggu: kerjakan A1-A7, B1, B2, B4; lewati B6, B7, B9.

## 14. Daftar Periksa Akhir Sebelum Dikumpulkan

**Aplikasi**
- [ ] `python -m unittest discover -s tests -v` lulus semua
- [ ] Aplikasi berjalan lewat Docker dari clone bersih dan lewat `flask run`
- [ ] Skenario 1-5 berjalan dari dropdown tanpa error
- [ ] Minimal 3 fitur berfungsi (ingest/normalisasi, triase/korelasi, dashboard/laporan)

**Repository**
- [ ] Visibility **Private**
- [ ] Dosen (`rofiq.fauzi@dsn.polines.ac.id`) sudah menerima undangan collaborator
- [ ] Tidak ada `.env`, API key, token, password, atau `data/*.db` di riwayat commit (`git log -p | grep -i -E "api_key|secret|password"`)
- [ ] `.env.example` hanya berisi placeholder

**README (10 butir)**
- [ ] 1 Identitas, nama/NIM, latar belakang, tujuan, ruang lingkup
- [ ] 2 Fitur dan contoh kasus
- [ ] 3 Diagram arsitektur (Mermaid)
- [ ] 4 Alur data/sequence diagram
- [ ] 5 Stack dan alasan, **pernyataan penggunaan AI** (aplikasi dan pengembangan) atau "Tidak menggunakan AI"
- [ ] 6 Instalasi dan `.env.example`
- [ ] 7 Screenshot asli dengan keterangan
- [ ] 8 Min. 3 skenario: input, hasil diharapkan, **hasil aktual**, bukti, kesimpulan
- [ ] 9 Keterbatasan, false positive/negative, keamanan, etika
- [ ] 10 Link video YouTube

**Video**
- [ ] 3-5 menit, Public/Unlisted, dapat dibuka tanpa izin
- [ ] Memuat: perkenalan, arsitektur, demo >= 3 fitur, (AI bila ada), pengujian, penutup
- [ ] Tidak menampilkan kredensial atau data sensitif

**Google Classroom** (isi semua kolom)
- [ ] Judul proyek
- [ ] Nama kelompok dan anggota (nama/NIM)
- [ ] Ringkasan aplikasi dan tiga fitur utama
- [ ] Teknologi/framework
- [ ] Tools AI dan model LLM (jika ada, termasuk yang dipakai saat pengembangan)
- [ ] Link repository GitHub Private
- [ ] Konfirmasi undangan collaborator dosen
- [ ] URL aplikasi (jika di-hosting; boleh kosong)
- [ ] Link video YouTube
- [ ] Petunjuk menjalankan aplikasi / rujukan README

## 15. Latihan Pemahaman untuk Demo (komponen 5%)

Setiap anggota harus bisa menjawab dan mempraktikkan:
1. Jelaskan alur data dari file log sampai insiden di dashboard (sebutkan file/fungsi yang terlibat).
2. Kenapa `Event` tidak disimpan di database, dan apa konsekuensinya bagi whitelist?
3. Bagaimana R02 berbeda dari R01, dan bagaimana R08 terpicu?
4. Hitung manual skor sebuah alert (bobot + volume + korelasi).
5. Ubah ambang R01 dari 10 ke 5 di `rules.yaml`, jalankan ulang, dan jelaskan perubahan hasilnya. Lalu kembalikan.
6. Tambahkan satu pola ke R04 (XSS) dan buktikan dengan tes.
7. Kenapa isi log tidak boleh dikirim ke LLM, dan kenapa dashboard memakai `textContent` bukan `innerHTML`?
8. Sebutkan dua false positive/negative yang diketahui dan cara memitigasinya.
9. Apa batas aplikasi ini (offline/batch, tanpa autentikasi, timezone diabaikan)?

## 16. Keterbatasan yang Diketahui (rujukan untuk README bagian 9)

- Deteksi berbasis regex; payload yang diobfuscasi lanjut dapat lolos (false negative).
- Teks sah yang meniru pola SQLi (mis. mengandung `' or x=y`) dapat memicu R03 (false positive); mitigasi: whitelist atau ubah pola di `rules.yaml`.
- R06 membutuhkan event dengan port tujuan (mis. Suricata flow/alert); log SSH/web saja tidak cukup.
- Zona waktu diabaikan; log lintas zona waktu harus diseragamkan sebelum diunggah.
- Syslog tanpa tahun memakai `LOG_YEAR`; log yang melewati pergantian tahun tidak ditangani.
- Whitelist tidak mengubah hasil lama karena event mentah tidak disimpan.
- Bukan monitoring real-time; tidak ada autentikasi bawaan (kecuali B9 dikerjakan).
