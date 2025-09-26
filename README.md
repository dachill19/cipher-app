# Cryptographic Cipher Tool

Sebuah aplikasi web sederhana untuk melakukan enkripsi dan dekripsi menggunakan berbagai jenis cipher klasik. Tool ini dapat memproses baik teks maupun file dengan antarmuka yang user-friendly.

## Kelompok 1

-   **Nama:** Daffa Hasanal Arkaan | **NIM:** L0123043
-   **Nama:** Luga Diori Benaya Siboro | **NIM:** L0123149
-   **Nama:** Dylansius Putra Prasetio | **NIM:** L0123046

## Penjelasan Projek

Cryptographic Cipher Tool adalah aplikasi web berbasis Flask yang memungkinkan pengguna untuk melakukan enkripsi dan dekripsi pada teks maupun file menggunakan berbagai algoritma cipher klasik. Aplikasi ini dibuat sebagai implementasi praktis dari konsep kriptografi dengan antarmuka grafis yang mudah digunakan.

Aplikasi ini mendukung pemrosesan berbagai jenis file seperti `.txt`, `.jpg`, `.mp4`, `.wav`, `.dat`, `.docx`, dan format file lainnya. Hasil enkripsi dapat diunduh dan disimpan ke komputer pengguna.

## Jenis Cipher yang Didukung

Tool ini mendukung 8 jenis cipher klasik untuk enkripsi dan dekripsi:

1. **Shift Cipher** - Cipher substitusi sederhana dengan pergeseran karakter
2. **Substitution Cipher** - Cipher yang mengganti setiap huruf dengan huruf lain
3. **Vigenère Cipher** - Cipher polyalphabetic menggunakan kata kunci
4. **Hill Cipher** - Cipher yang menggunakan matriks untuk enkripsi
5. **Affine Cipher** - Cipher yang menggunakan fungsi matematika linear
6. **Permutation Cipher** - Cipher yang mengacak posisi karakter
7. **Playfair Cipher** - Cipher yang menggunakan tabel 5x5
8. **OTP (One-Time Pad)** - Cipher dengan kunci acak sepanjang pesan

## Cara Menjalankan Projek

### 1. Clone Repository

```bash
git clone https://github.com/dachill19/cipher-app.git
cd cipher-app
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Jalankan Aplikasi

```bash
python app.py
```

Setelah menjalankan perintah di atas, buka browser dan akses `http://localhost:5000` untuk menggunakan aplikasi.

## File Testing yang Disediakan

Untuk memudahkan testing, kami telah menyediakan beberapa file:

-   **`test.txt`** - File teks untuk testing input file
-   **`otp_key_10000.txt`** - File kunci untuk cipher OTP yang berisi 10,000 karakter acak

## Cara Menggunakan

1. **Pilih Jenis Cipher** dari dropdown "Cipher Type"
2. **Masukkan Kunci Enkripsi** di field "Encryption Key"
    - Untuk OTP, gunakan file `otp_key_10000.txt` yang sudah disediakan
3. **Pilih Metode Input:**
    - **Text Input:** Ketik langsung teks yang ingin diproses
    - **File Upload:** Upload file dari komputer (drag-and-drop atau klik)
4. **Pilih Aksi:**
    - **Encrypt:** Untuk mengenkripsi teks/file
    - **Decrypt:** Untuk mendekripsi teks/file
    - **Clear:** Untuk menghapus input
5. **Download Hasil** setelah pemrosesan selesai

## Contoh Penggunaan

### Text Encryption

-   Input: `abcxyz`
-   Encrypted: `FGHCDE`
-   Decrypted: `ABCXYZ`

### File Encryption

-   Semua jenis file dapat dienkripsi (gambar, video, audio, dokumen, dll.)
-   File hasil enkripsi akan berformat `.dat`
-   File dapat didekripsi kembali ke format aslinya

## Status Implementasi

| No  | Cipher Type         | Status | Keterangan                 |
| --- | ------------------- | ------ | -------------------------- |
| 1   | Shift Cipher        | ✅     | Berhasil diimplementasikan |
| 2   | Substitution Cipher | ✅     | Berhasil diimplementasikan |
| 3   | Affine Cipher       | ✅     | Berhasil diimplementasikan |
| 4   | Vigenère Cipher     | ✅     | Berhasil diimplementasikan |
| 5   | Hill Cipher         | ✅     | Berhasil diimplementasikan |
| 6   | Permutation Cipher  | ✅     | Berhasil diimplementasikan |
| 7   | Playfair Cipher     | ✅     | Berhasil diimplementasikan |
| 8   | OTP Cipher          | ✅     | Berhasil diimplementasikan |

## Link Repository

🔗 **GitHub:** [https://github.com/dachill19/cipher-app](https://github.com/dachill19/cipher-app)

---

_Tugas Kriptografi - Universitas Sebelas Maret_
