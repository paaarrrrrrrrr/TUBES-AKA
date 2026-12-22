package main

import (
	"bufio"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed index.html
var page []byte

var columns = []string{"Scenario Description", "Attack Steps", "Impact", "Vulnerability", "Detection Method", "Solution"}

type Result struct {
	N         int     `json:"n"`
	Chars     int     `json:"chars"`
	Matches   int     `json:"matches"`
	Iterative float64 `json:"iterative"`
	Recursive float64 `json:"recursive"`
}

const (
	samples   = 15
	minSample = 2 * time.Millisecond
	maxCell   = 500_000
)

func load(src io.Reader, limit int) (rows [][][]rune, total, skipped int, err error) {
	br := bufio.NewReader(src)
	if b, _ := br.Peek(3); string(b) == "\ufeff" {
		br.Discard(3)
	}
	r := csv.NewReader(br)
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		return nil, 0, 0, err
	}
	var idx []int
	for i, h := range header {
		if slices.Contains(columns, strings.TrimSpace(h)) {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		for i := range header {
			idx = append(idx, i)
		}
	}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			return rows, total, skipped, nil
		}
		if _, bad := err.(*csv.ParseError); bad {
			skipped++
			continue
		}
		if err != nil {
			return nil, 0, 0, err
		}
		total++
		if len(rows) >= limit {
			continue
		}
		var row [][]rune
		for _, i := range idx {
			row = append(row, lowerRunes(rec[i]))
		}
		rows = append(rows, row)
	}
}

type searchFunc func(text, pattern []rune, lps []int) int

func sample(rows [][][]rune, pattern []rune, search searchFunc) (micros float64, matches int) {
	runs := 0
	start := time.Now()
	for {
		matches = 0
		lps := buildLPS(pattern)
		for _, row := range rows {
			for _, t := range row {
				matches += search(t, pattern, lps)
			}
		}
		runs++
		if elapsed := time.Since(start); elapsed >= minSample {
			return float64(elapsed.Nanoseconds()) / 1000 / float64(runs), matches
		}
	}
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	slices.Sort(v)
	return v[len(v)/2]
}

func measure(rows [][][]rune, pattern []rune, method string) Result {
	res := Result{N: len(rows)}
	for _, row := range rows {
		for _, t := range row {
			res.Chars += len(t)
		}
	}
	var searches []searchFunc
	var order []int
	if method != "recursive" {
		searches, order = append(searches, kmpIterative), append(order, 0)
	}
	if method != "iterative" {
		searches, order = append(searches, kmpRecursive), append(order, 1)
	}
	times := make([][]float64, 2)
	runtime.GC()
	for _, search := range searches {
		sample(rows, pattern, search)
	}
	for s := range samples {
		for k := range searches {
			if s%2 == 1 {
				k = len(searches) - 1 - k
			}
			micros, matches := sample(rows, pattern, searches[k])
			times[order[k]] = append(times[order[k]], micros)
			res.Matches = matches
		}
	}
	res.Iterative, res.Recursive = median(times[0]), median(times[1])
	return res
}

func run(w http.ResponseWriter, req *http.Request) {
	fail := func(msg string) { http.Error(w, msg, http.StatusBadRequest) }
	req.Body = http.MaxBytesReader(w, req.Body, 200<<20)
	file, _, err := req.FormFile("csv")
	if err != nil {
		fail("Pilih file CSV terlebih dahulu (maksimal 200 MB).")
		return
	}
	defer file.Close()
	pattern := lowerRunes(req.FormValue("pattern"))
	if len(pattern) == 0 {
		fail("Pattern tidak boleh kosong.")
		return
	}
	method := req.FormValue("method")
	if method != "iterative" && method != "recursive" && method != "both" {
		fail("Pilih metode: iteratif, rekursif, atau keduanya.")
		return
	}
	var sizes []int
	for _, s := range splitList(req.FormValue("sizes")) {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			fail("Ukuran input harus bilangan bulat positif: " + s)
			return
		}
		sizes = append(sizes, n)
	}
	if len(sizes) == 0 {
		fail("Isi minimal satu ukuran input, misalnya 100.")
		return
	}
	slices.Sort(sizes)
	rows, total, skipped, err := load(file, sizes[len(sizes)-1])
	if err != nil || len(rows) == 0 {
		fail("CSV tidak bisa dibaca atau kosong.")
		return
	}
	for i := range sizes {
		sizes[i] = min(sizes[i], len(rows))
	}
	if method != "iterative" {
		for _, row := range rows {
			for _, t := range row {
				if len(t) > maxCell {
					fail("Ada sel yang terlalu panjang untuk versi rekursif. Pilih metode iteratif.")
					return
				}
			}
		}
	}
	results := []Result{}
	for _, n := range slices.Compact(sizes) {
		results = append(results, measure(rows[:n], pattern, method))
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"totalRows": total, "skipped": skipped, "results": results})
}

func main() {
	http.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	http.HandleFunc("POST /api/run", run)
	var listener net.Listener
	var err error
	for _, port := range []string{"8080", "3000", "5500", "0"} {
		if listener, err = net.Listen("tcp", "127.0.0.1:"+port); err == nil {
			break
		}
	}
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("Buka http://" + listener.Addr().String())
	fmt.Println(http.Serve(listener, nil))
}
