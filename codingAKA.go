package main

import (
	"bufio"
	"cmp"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

func buildLPS(pattern []rune) []int {
	m := len(pattern)
	lps := make([]int, m)
	length := 0
	i := 1

	for i < m {
		if pattern[i] == pattern[length] {
			length++
			lps[i] = length
			i++
		} else if length != 0 {
			length = lps[length-1]
		} else {
			lps[i] = 0
			i++
		}
	}
	return lps
}

func kmpSearch(text, pattern []rune, lps []int) []int {
	n, m := len(text), len(pattern)
	if m == 0 || n < m {
		return nil
	}

	var positions []int
	i, j := 0, 0

	for i < n {
		if text[i] == pattern[j] {
			i++
			j++
			if j == m {
				positions = append(positions, i-j)
				j = lps[j-1]
			}
		} else if j != 0 {
			j = lps[j-1]
		} else {
			i++
		}
	}
	return positions
}

func toRunesLower(s string, lower bool) []rune {
	if lower {
		s = strings.ToLower(s)
	}
	return []rune(s)
}

func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.Trim(item, " \t"); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func commas(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var digits []byte
	for k := 0; n > 0; k++ {
		if k > 0 && k%3 == 0 {
			digits = append(digits, ',')
		}
		digits = append(digits, byte('0'+n%10))
		n /= 10
	}
	if neg {
		digits = append(digits, '-')
	}
	for l, r := 0, len(digits)-1; l < r; l, r = l+1, r-1 {
		digits[l], digits[r] = digits[r], digits[l]
	}
	return string(digits)
}

type counter struct {
	keys []string
	vals map[string]int
}

func newCounter() *counter { return &counter{vals: map[string]int{}} }

func (c *counter) add(k string) {
	if _, ok := c.vals[k]; !ok {
		c.keys = append(c.keys, k)
	}
	c.vals[k]++
}

type kv struct {
	key string
	val int
}

func (c *counter) top(n int) []kv {
	items := make([]kv, 0, len(c.keys))
	for _, k := range c.keys {
		items = append(items, kv{k, c.vals[k]})
	}
	slices.SortStableFunc(items, func(a, b kv) int {
		return cmp.Compare(b.val, a.val)
	})
	return items[:min(n, len(items))]
}

var defaultColumns = []string{
	"Scenario Description",
	"Attack Steps",
	"Impact",
	"Vulnerability",
	"Detection Method",
	"Solution",
}

var defaultPatterns = []string{
	"SQL Injection", "Cross-Site Scripting", "XSS", "CSRF",
	"Buffer Overflow", "Privilege Escalation", "Remote Code Execution",
	"Phishing", "Ransomware", "Malware", "Trojan", "Rootkit", "Keylogger",
	"Backdoor", "Brute Force", "Man-in-the-Middle", "Zero-Day",
	"Denial of Service", "DDoS", "Spoofing", "Payload", "Exfiltration",
	"Social Engineering", "Session Hijacking", "Path Traversal",
	"Command Injection", "Credential", "Encryption", "Firewall",
	"Multi-Factor Authentication",
}

type colRef struct {
	name string
	idx  int
}

func main() {
	csvPath := flag.String("csv", "", "path ke Attack_Dataset.csv (wajib)")
	outPath := flag.String("out", "kmp_matches.csv", "file CSV hasil kecocokan")
	patternsFlag := flag.String("patterns", "", "daftar signature dipisah koma (default: 30 signature bawaan)")
	columnsFlag := flag.String("columns", "", "daftar kolom dipisah koma (default: 6 kolom teks bawaan)")
	caseSensitive := flag.Bool("case-sensitive", false, "pencarian sensitif huruf besar/kecil")
	context := flag.Int("context", 40, "jumlah karakter konteks di kiri/kanan kecocokan")
	flag.Parse()

	if *csvPath == "" {
		fmt.Fprintln(os.Stderr, "Gunakan: go run kmp_scan.go -csv Attack_Dataset.csv [-out hasil.csv]")
		os.Exit(2)
	}

	patterns := defaultPatterns
	if *patternsFlag != "" {
		patterns = splitList(*patternsFlag)
	}
	columns := defaultColumns
	if *columnsFlag != "" {
		columns = splitList(*columnsFlag)
	}

	needles := make([][]rune, len(patterns))
	lpsTable := make([][]int, len(patterns))
	for k, p := range patterns {
		needles[k] = toRunesLower(p, !*caseSensitive)
		lpsTable[k] = buildLPS(needles[k])
	}

	in, err := os.Open(*csvPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Gagal membuka CSV:", err)
		os.Exit(1)
	}
	defer in.Close()

	br := bufio.NewReaderSize(in, 1<<20)
	if bom, _ := br.Peek(3); len(bom) == 3 && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF {
		br.Discard(3)
	}
	reader := csv.NewReader(br)
	reader.LazyQuotes = true

	header, err := reader.Read()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Gagal membaca header CSV:", err)
		os.Exit(1)
	}

	headerIdx := map[string]int{}
	for i, h := range header {
		headerIdx[strings.Trim(h, " \t")] = i
	}
	var cols []colRef
	for _, c := range columns {
		if idx, ok := headerIdx[strings.Trim(c, " \t")]; ok {
			cols = append(cols, colRef{strings.Trim(c, " \t"), idx})
		}
	}
	idCol, hasID := headerIdx["ID"]
	titleCol, hasTitle := headerIdx["Title"]

	outFile, err := os.Create(*outPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Gagal membuat file output:", err)
		os.Exit(1)
	}
	defer outFile.Close()
	w := csv.NewWriter(outFile)
	w.Write([]string{"record_id", "title", "column", "pattern", "position", "end_position", "context"})

	byPattern := newCounter()
	byColumn := newCounter()
	recordsHit := map[string]bool{}
	totalMatches, totalChars, rows, skipped := 0, 0, 0, 0

	start := time.Now()

	for {
		rec, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				skipped++
				continue
			}
			fmt.Fprintln(os.Stderr, "Gagal membaca CSV:", err)
			os.Exit(1)
		}

		recID := strconv.Itoa(rows)
		if hasID {
			recID = rec[idCol]
		}
		title := ""
		if hasTitle {
			title = rec[titleCol]
		}
		rows++

		for _, c := range cols {
			raw := rec[c.idx]
			rawRunes := toRunesLower(raw, false)
			totalChars += len(rawRunes)
			if len(rawRunes) == 0 {
				continue
			}
			haystack := rawRunes
			if !*caseSensitive {
				haystack = toRunesLower(raw, true)
			}

			for k, pat := range patterns {
				hits := kmpSearch(haystack, needles[k], lpsTable[k])
				for _, pos := range hits {
					lo := pos - *context
					if lo < 0 {
						lo = 0
					}
					hi := pos + len(needles[k]) + *context
					if hi > len(rawRunes) {
						hi = len(rawRunes)
					}
					snippet := make([]rune, 0, hi-lo)
					for _, r := range rawRunes[lo:hi] {
						if r == '\n' || r == '\r' {
							r = ' '
						}
						snippet = append(snippet, r)
					}

					w.Write([]string{
						recID, title, c.name, pat,
						strconv.Itoa(pos), strconv.Itoa(pos + len(needles[k]) - 1),
						"..." + string(snippet) + "...",
					})
					totalMatches++
					byPattern.add(pat)
					byColumn.add(c.name)
					recordsHit[recID] = true
				}
			}
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		fmt.Fprintln(os.Stderr, "Gagal menulis output:", err)
		os.Exit(1)
	}
	elapsed := time.Since(start)

	fmt.Printf("Baris dataset      : %s\n", commas(rows))
	if skipped > 0 {
		fmt.Printf("Baris dilewati     : %s (format rusak)\n", commas(skipped))
	}
	fmt.Printf("Kolom dipindai     : %d\n", len(cols))
	fmt.Printf("Total karakter (n) : %s\n", commas(totalChars))
	fmt.Printf("Pola dicari (P)    : %d\n", len(patterns))
	fmt.Printf("Total kecocokan    : %s pada %s record\n", commas(totalMatches), commas(len(recordsHit)))
	fmt.Printf("Waktu pemindaian   : %.2f detik\n", elapsed.Seconds())
	fmt.Printf("Hasil disimpan ke  : %s\n\n", *outPath)

	fmt.Println("Top signature:")
	for _, e := range byPattern.top(15) {
		fmt.Printf("  %-32s %8s\n", e.key, commas(e.val))
	}
	fmt.Println("\nPer kolom:")
	for _, e := range byColumn.top(len(byColumn.keys)) {
		fmt.Printf("  %-24s %8s\n", e.key, commas(e.val))
	}
}
