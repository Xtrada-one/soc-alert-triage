# Checklist Uji Manual UI — SOC Alert Triage Dashboard

Gunakan daftar ini saat menguji aplikasi langsung di browser (`http://localhost:8000`) sebelum pengambilan screenshot (A2) dan pengisian hasil aktual di README (A3). Pastikan Console browser (DevTools) bersih dari error selama pengujian.

## Persiapan
- Jalankan server lokal (`$env:LOG_YEAR=2026; flask --app app run --port 8000` atau `LOG_YEAR=2026 flask --app app run --port 8000`) atau `docker compose up --build`.
- Buka `http://localhost:8000` dan buka tab **Console** di browser DevTools.

---

## Daftar Uji Fungsional & Antarmuka

### 1. Unggah Log
- [ ] **Unggah 1 file:** Pilih `sample_logs/auth_bruteforce.log`, biarkan format `Deteksi otomatis`, klik **Analisis log** -> notifikasi selesai muncul, strip severity dan daftar insiden terisi, tidak ada error di Console.
- [ ] **Unggah 3 file sekaligus:** Pilih `auth_bruteforce.log`, `web_attacks.log`, dan `suricata_scan.json` bersamaan -> hasil tergabung, `203.0.113.45` tampil di peringkat teratas dengan badge `Critical` dan chip `terkorelasi`.

### 2. Skenario Uji (Dropdown)
- [ ] **Skenario 1 (SSH brute force):** Pilih dan klik **Jalankan skenario** -> `203.0.113.45` memicu R01 dan R02 (Critical).
- [ ] **Skenario 2 (Serangan web):** Jalankan -> `203.0.113.45` memicu R03, R04, R05, R07, R08; `198.51.100.77` hanya R04.
- [ ] **Skenario 3 (Trafik normal):** Jalankan -> `0 alert`, `0 insiden`, pesan "Tidak ada alert pada log ini."
- [ ] **Skenario 4 (Serangan multi-sumber):** Jalankan -> `203.0.113.45` memiliki alert R01–R09 terkorelasi, timeline terisi, grafik IP teratas terisi.
- [ ] **Skenario 5 (Log rusak):** Jalankan -> aplikasi tidak crash, notifikasi dan **peringatan di strip ringkasan** menampilkan jumlah baris tidak valid yang dilewati, baris valid (`R03`) tetap terdeteksi.
- [ ] **Skenario 6 (Alert sensor Wazuh):** Jalankan -> muncul alert level Medium/High/Critical serta entri fallback ke nama agent (`db01`); event level rendah (< 5) diabaikan.

### 3. Filter, Pencarian, dan Status Alert
- [ ] **Filter severity:** Buka tab **Semua alert**, pilih `Critical` lalu `High` -> baris tabel tersaring sesuai severity.
- [ ] **Filter status:** Pilih status tertentu -> hanya alert berstatus tersebut yang tampil.
- [ ] **Pencarian (`Cari`):** Ketik IP (`203.0.113.45`) atau ID rule (`R03`) -> tabel langsung menyaring hasil.
- [ ] **Sinkronisasi status insiden:** Ubah dropdown status salah satu alert (mis. ke `True Positive` atau semua alert satu IP ke `False Positive`), lalu kembali ke tab **Insiden** -> status insiden ikut berubah.

### 4. Whitelist IP
- [ ] **Validasi IP tidak valid:** Buka tab **Whitelist IP**, masukkan `bukan-ip` lalu klik **Tambah** -> muncul pesan error di banner notifikasi, data tidak masuk tabel.
- [ ] **Tambah & efek whitelist:** Masukkan `203.0.113.45` dengan catatan, klik **Tambah** -> muncul di tabel whitelist. Jalankan ulang Skenario 1 -> `203.0.113.45` diabaikan pada analisis baru, sedangkan hasil analisis lama tidak berubah.
- [ ] **Hapus whitelist:** Klik **Hapus** pada IP tersebut -> IP terhapus dari daftar whitelist.

### 5. Manajemen Hasil Analisis & Ekspor Laporan
- [ ] **Hapus hasil analisis:** Pilih satu hasil di dropdown **Hasil analisis**, klik **Hapus hasil ini**, konfirmasi -> hasil terhapus dan tampilan berpindah/kosong dengan bersih.
- [ ] **Unduh `.md`:** Klik **Unduh laporan (.md)** -> file `laporan-insiden-<id>.md` terunduh dan berisi ringkasan severity, daftar insiden, rekomendasi, dan contoh bukti.
- [ ] **Laporan cetak:** Klik **Laporan cetak** -> tab baru `/report` terbuka rapi; cek pratinjau cetak (`Ctrl+P`) bahwa blok insiden tidak terpotong janggal.

### 6. Responsivitas & Aksesibilitas Keyboard
- [ ] **Layar sempit (`< 860 px`):** Perkecil lebar jendela browser di bawah 860 px (atau gunakan Responsive Mode DevTools) -> layout 2 kolom menjadi 1 kolom, kolom periode tersembunyi rapi tanpa overflow horizontal yang mengganggu.
- [ ] **Navigasi keyboard:** Gunakan tombol `Tab` untuk berpindah antar kontrol, dropdown, tab, dan baris tabel insiden; tekan `Enter` atau `Spasi` pada baris insiden -> detail bukti dan rekomendasi terbuka/tertutup dengan indikator fokus terlihat jelas.

### 7. Fitur Opsional (jika diaktifkan di `.env`)
- [ ] **AI (Ollama/Gemini):** Jika `LLM_PROVIDER` aktif, uji tombol **Jelaskan dengan AI** pada detail insiden dan **Buat ringkasan eksekutif**; pastikan tombol nonaktif saat menunggu respons dan label penafian tampil.
- [ ] **HTTP Basic Auth:** Jika `APP_USER` & `APP_PASSWORD` diisi, akses dari sesi incognito harus meminta login dan menolak kredensial salah (`401`).

---

## Catatan Temuan Bug (jika ada)
- Tanggal uji: `(ISI)`
- Penguji: `(ISI)`
- Bug yang ditemukan / perbaikan: `(ISI atau tulis "Tidak ada bug ditemukan")`
