# TUBES-AKA

KMP Lab: membandingkan waktu Knuth-Morris-Pratt iteratif dan rekursif.

## Menjalankan
Butuh Go 1.22+.

    go run .

Buka alamat yang muncul di terminal. Tampilan memuat Tailwind, Chart.js, dan font dari CDN (butuh internet).

## Format CSV
Baris pertama adalah header. Kolom yang dicari: Scenario Description, Attack Steps,
Impact, Vulnerability, Detection Method, Solution. Jika tidak ada satu pun, semua kolom dipakai.
Baris yang rusak dilewati dan jumlahnya ditampilkan.

## Metode pengukuran
- Pencarian tidak membedakan huruf besar/kecil. Match yang tumpang tindih ikut dihitung.
- Tiap ukuran: 1 kali pemanasan, lalu 15 sampel (minimal 2 ms per sampel). Hasil = median.
- Urutan iteratif/rekursif diselang-seling. Waktu pembuatan LPS ikut dihitung.
- Sumbu X grafik adalah jumlah karakter teks.
- Metode rekursif menolak sel lebih dari 500.000 karakter agar stack tidak meluap.
- Kompleksitas waktu keduanya O(n + m). Ruang: iteratif O(m), rekursif hingga O(n + m).
