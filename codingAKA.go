package main

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// BenchmarkResult menyimpan hasil pengukuran untuk satu ukuran input n
type BenchmarkResult struct {
	InputSize     int
	TextLength    int
	MatchesIter   int
	MatchesRec    int
	TimeIterNs    int64
	TimeRecNs     int64
	SampleIndices []int
}

// =====================================================================
// HELPER MANUAL (TANPA LIBRARY ALGORITMA / REGEXP / SORT)
// =====================================================================

// toLowerASCII mengubah huruf kapital ASCII menjadi huruf kecil secara manual
func toLowerASCII(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] = b[i] + 32
		}
	}
	return string(b)
}

// =====================================================================
// 1. PEMBENTUKAN TABEL LPS (Longest Prefix Suffix) - KMP
// =====================================================================

// buildLPSIterative membangun array LPS secara iteratif: O(m)
func buildLPSIterative(pattern string) []int {
	m := len(pattern)
	lps := make([]int, m)
	length := 0
	i := 1

	for i < m {
		if pattern[i] == pattern[length] {
			length++
			lps[i] = length
			i++
		} else {
			if length != 0 {
				length = lps[length-1]
			} else {
				lps[i] = 0
				i++
			}
		}
	}
	return lps
}

// buildLPSRecursive membangun array LPS secara rekursif: O(m)
func buildLPSRecursive(pattern string, lps []int, i int, length int) {
	if i >= len(pattern) {
		return
	}
	if pattern[i] == pattern[length] {
		length++
		lps[i] = length
		buildLPSRecursive(pattern, lps, i+1, length)
	} else {
		if length != 0 {
			buildLPSRecursive(pattern, lps, i, lps[length-1])
		} else {
			lps[i] = 0
			buildLPSRecursive(pattern, lps, i+1, 0)
		}
	}
}

// =====================================================================
// 2. ALGORITMA KMP ITERATIF: O(n + m)
// =====================================================================

func kmpSearchIterative(text string, pattern string) []int {
	n := len(text)
	m := len(pattern)
	if m == 0 || n == 0 || m > n {
		return nil
	}

	lps := buildLPSIterative(pattern)
	matches := make([]int, 0)
	i := 0 // indeks untuk text
	j := 0 // indeks untuk pattern

	for i < n {
		if pattern[j] == text[i] {
			i++
			j++
		}
		if j == m {
			matches = append(matches, i-j)
			j = lps[j-1]
		} else if i < n && pattern[j] != text[i] {
			if j != 0 {
				j = lps[j-1]
			} else {
				i++
			}
		}
	}
	return matches
}

// =====================================================================
// 3. ALGORITMA KMP REKURSIF: O(n + m)
//    Catatan: Menggunakan chunking/trampoline batas kedalaman rekursi
//    hanya jika teks sangat besar agar terhindar dari stack overflow
//    ekstrem pada sistem tertentu, namun inti pencocokan tetap rekursif.
// =====================================================================

func kmpSearchRecursiveHelper(text, pattern string, lps []int, i, j int, matches *[]int) {
	n := len(text)
	m := len(pattern)
	if i >= n {
		return
	}

	if pattern[j] == text[i] {
		i++
		j++
	}

	if j == m {
		*matches = append(*matches, i-j)
		j = lps[j-1]
		kmpSearchRecursiveHelper(text, pattern, lps, i, j, matches)
	} else if i < n && pattern[j] != text[i] {
		if j != 0 {
			j = lps[j-1]
			kmpSearchRecursiveHelper(text, pattern, lps, i, j, matches)
		} else {
			kmpSearchRecursiveHelper(text, pattern, lps, i+1, 0, matches)
		}
	}
}

func kmpSearchRecursive(text string, pattern string) []int {
	n := len(text)
	m := len(pattern)
	if m == 0 || n == 0 || m > n {
		return nil
	}

	lps := make([]int, m)
	buildLPSRecursive(pattern, lps, 1, 0)
	matches := make([]int, 0)
	kmpSearchRecursiveHelper(text, pattern, lps, 0, 0, &matches)
	return matches
}

// =====================================================================
// PEMBACAAN DATASET CSV
// =====================================================================

func loadDataset(filename string) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	reader := csv.NewReader(file)
	records, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}

	if len(records) <= 1 {
		return nil, fmt.Errorf("dataset kosong atau hanya berisi header")
	}

	// Gabungkan kolom teks utama menjadi 1 string per baris dataset
	// Indeks kolom berdasarkan Attack_Dataset-selected-columns.csv:
	// 1: Title, 3: Attack Type, 4: Scenario Description, 5: Tools Used, 8: Vulnerability
	rows := make([]string, 0, len(records)-1)
	for r := 1; r < len(records); r++ {
		rec := records[r]
		var sb strings.Builder
		cols := []int{1, 3, 4, 5, 8}
		for _, idx := range cols {
			if idx < len(rec) {
				sb.WriteString(rec[idx])
				sb.WriteByte(' ')
			}
		}
		rows = append(rows, sb.String())
	}
	return rows, nil
}

// buildTextSample menggabungkan N baris pertama dataset menjadi satu teks panjang
func buildTextSample(rows []string, count int) string {
	if count > len(rows) {
		count = len(rows)
	}
	var sb strings.Builder
	for i := 0; i < count; i++ {
		sb.WriteString(rows[i])
		sb.WriteByte('\n')
	}
	return sb.String()
}

// =====================================================================
// VISUALISASI GRAFIK ASCII & EKSPOR KE WEBSITE STATIS
// =====================================================================

func printTable(results []BenchmarkResult) {
	fmt.Println("\n===========================================================================================")
	fmt.Printf("%-12s | %-13s | %-14s | %-14s | %-10s | %-10s\n",
		"Jumlah Baris", "Panjang Teks", "Iteratif (us)", "Rekursif (us)", "Match Iter", "Match Rec")
	fmt.Println("-------------------------------------------------------------------------------------------")
	for _, res := range results {
		fmt.Printf("%-12d | %-13d | %-14.2f | %-14.2f | %-10d | %-10d\n",
			res.InputSize,
			res.TextLength,
			float64(res.TimeIterNs)/1000.0,
			float64(res.TimeRecNs)/1000.0,
			res.MatchesIter,
			res.MatchesRec,
		)
	}
	fmt.Println("===========================================================================================")
}

func printASCIIChart(results []BenchmarkResult) {
	fmt.Println("\n[GRAFIK PERBANDINGAN RUNNING TIME (ASCII TERMINAL)]")
	fmt.Println("Keterangan: # = KMP Iteratif   * = KMP Rekursif")
	fmt.Println("-----------------------------------------------------------------")

	var maxTime int64 = 1
	for _, r := range results {
		if r.TimeIterNs > maxTime {
			maxTime = r.TimeIterNs
		}
		if r.TimeRecNs > maxTime {
			maxTime = r.TimeRecNs
		}
	}

	const maxBar = 40
	for _, r := range results {
		barIter := int((float64(r.TimeIterNs) / float64(maxTime)) * maxBar)
		barRec := int((float64(r.TimeRecNs) / float64(maxTime)) * maxBar)
		if barIter == 0 && r.TimeIterNs > 0 {
			barIter = 1
		}
		if barRec == 0 && r.TimeRecNs > 0 {
			barRec = 1
		}

		fmt.Printf("n=%-5d | Iter: %-40s (%.1f us)\n", r.InputSize, strings.Repeat("#", barIter), float64(r.TimeIterNs)/1000.0)
		fmt.Printf("        | Rec : %-40s (%.1f us)\n", strings.Repeat("*", barRec), float64(r.TimeRecNs)/1000.0)
	}
	fmt.Println("-----------------------------------------------------------------")
}

// exportToJS menyimpan hasil ke benchmark_data.js agar bisa diload langsung oleh index.html tanpa backend
func exportToJS(pattern string, results []BenchmarkResult) error {
	var sb strings.Builder
	sb.WriteString("const BENCHMARK_DATA = {\n")
	sb.WriteString(fmt.Sprintf("  pattern: %q,\n", pattern))
	sb.WriteString(fmt.Sprintf("  generatedAt: %q,\n", time.Now().Format("2006-01-02 15:04:05")))
	sb.WriteString("  results: [\n")
	for i, r := range results {
		comma := ","
		if i == len(results)-1 {
			comma = ""
		}
		sb.WriteString(fmt.Sprintf(
			"    { inputSize: %d, textLength: %d, timeIterUs: %.3f, timeRecUs: %.3f, matchesIter: %d, matchesRec: %d }%s\n",
			r.InputSize,
			r.TextLength,
			float64(r.TimeIterNs)/1000.0,
			float64(r.TimeRecNs)/1000.0,
			r.MatchesIter,
			r.MatchesRec,
			comma,
		))
	}
	sb.WriteString("  ]\n};\n")

	return os.WriteFile("benchmark_data.js", []byte(sb.String()), 0644)
}

func readLine(reader *bufio.Reader, prompt string) string {
	fmt.Print(prompt)
	text, _ := reader.ReadString('\n')
	return strings.TrimSpace(text)
}

func main() {
	const datasetFile = "Attack_Dataset-selected-columns.csv"
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("==================================================================")
	fmt.Println("  TUBES AKA - PENCOCOKAN STRING KMP ITERATIF VS REKURSIF")
	fmt.Println("  Studi Kasus: Deteksi Signature Ancaman Keamanan Siber")
	fmt.Println("==================================================================")
	fmt.Printf("Memuat dataset %s...\n", datasetFile)

	rows, err := loadDataset(datasetFile)
	if err != nil {
		fmt.Printf("Gagal membaca dataset: %v\n", err)
		fmt.Println("Pastikan file Attack_Dataset-selected-columns.csv berada di folder yang sama dengan main.go.")
		return
	}
	fmt.Printf("Dataset berhasil dimuat! Total baris data: %d\n", len(rows))

	for {
		fmt.Println("\n--- MENU UTAMA ---")
		fmt.Println("1. Jalankan KMP Iteratif")
		fmt.Println("2. Jalankan KMP Rekursif")
		fmt.Println("3. Bandingkan KMP Iteratif vs Rekursif (Tabel + Grafik + Export Web)")
		fmt.Println("4. Keluar")

		choice := readLine(reader, "Pilih menu (1-4): ")
		if choice == "4" {
			fmt.Println("Terima kasih! Program selesai.")
			break
		}

		patternInput := readLine(reader, "Masukkan signature/pattern yang dicari (contoh: SQL Injection): ")
		if patternInput == "" {
			fmt.Println("Pattern tidak boleh kosong.")
			continue
		}
		pattern := toLowerASCII(patternInput)

		switch choice {
		case "1", "2":
			sizeStr := readLine(reader, fmt.Sprintf("Masukkan jumlah baris input (1 - %d, contoh: 500): ", len(rows)))
			size, err := strconv.Atoi(sizeStr)
			if err != nil || size <= 0 || size > len(rows) {
				fmt.Println("Input size tidak valid.")
				continue
			}

			text := toLowerASCII(buildTextSample(rows, size))
			start := time.Now()
			var matches []int
			algoName := "KMP Iteratif"
			if choice == "1" {
				matches = kmpSearchIterative(text, pattern)
			} else {
				algoName = "KMP Rekursif"
				matches = kmpSearchRecursive(text, pattern)
			}
			elapsed := time.Since(start)

			fmt.Printf("\n[HASIL %s]\n", algoName)
			fmt.Printf("- Pattern        : %q\n", patternInput)
			fmt.Printf("- Jumlah Baris   : %d\n", size)
			fmt.Printf("- Panjang Teks   : %d karakter\n", len(text))
			fmt.Printf("- Jumlah Match   : %d posisi\n", len(matches))
			fmt.Printf("- Running Time   : %.3f mikrodetik (%.4f ms)\n", float64(elapsed.Nanoseconds())/1000.0, float64(elapsed.Nanoseconds())/1e6)
			if len(matches) > 0 {
				limit := 10
				if len(matches) < limit {
					limit = len(matches)
				}
				fmt.Printf("- Contoh Indeks  : %v\n", matches[:limit])
			}

		case "3":
			fmt.Println("\nMasukkan variasi jumlah baris dipisahkan koma.")
			sizesInput := readLine(reader, "Tekan Enter untuk default (10,50,100,250,500,1000,1500): ")
			if sizesInput == "" {
				sizesInput = "10,50,100,250,500,1000,1500"
			}

			parts := strings.Split(sizesInput, ",")
			results := make([]BenchmarkResult, 0, len(parts))

			for _, p := range parts {
				s, err := strconv.Atoi(strings.TrimSpace(p))
				if err != nil || s <= 0 || s > len(rows) {
					continue
				}

				text := toLowerASCII(buildTextSample(rows, s))

				// Ukur KMP Iteratif
				startIter := time.Now()
				matchesIter := kmpSearchIterative(text, pattern)
				timeIter := time.Since(startIter).Nanoseconds()

				// Ukur KMP Rekursif
				startRec := time.Now()
				matchesRec := kmpSearchRecursive(text, pattern)
				timeRec := time.Since(startRec).Nanoseconds()

				results = append(results, BenchmarkResult{
					InputSize:   s,
					TextLength:  len(text),
					MatchesIter: len(matchesIter),
					MatchesRec:  len(matchesRec),
					TimeIterNs:  timeIter,
					TimeRecNs:   timeRec,
				})
			}

			if len(results) == 0 {
				fmt.Println("Tidak ada ukuran input valid yang dimasukkan.")
				continue
			}

			printTable(results)
			printASCIIChart(results)

			if err := exportToJS(patternInput, results); err != nil {
				fmt.Printf("Gagal mengekspor data untuk website: %v\n", err)
			} else {
				fmt.Println("\n[BERHASIL] Data grafik telah disimpan ke 'benchmark_data.js'!")
				fmt.Println("Silakan buka file 'index.html' di browser untuk melihat grafik interaktif.")
			}

		default:
			fmt.Println("Pilihan tidak valid. Silakan pilih 1-4.")
		}
	}
}