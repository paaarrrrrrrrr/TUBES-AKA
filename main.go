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

const repeats = 50

func load(src io.Reader) ([][][]rune, error) {
	br := bufio.NewReader(src)
	if b, _ := br.Peek(3); string(b) == "\ufeff" {
		br.Discard(3)
	}
	r := csv.NewReader(br)
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		return nil, err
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
	var rows [][][]rune
	for {
		rec, err := r.Read()
		if err == io.EOF {
			return rows, nil
		}
		if _, bad := err.(*csv.ParseError); bad {
			continue
		}
		if err != nil {
			return nil, err
		}
		var row [][]rune
		for _, i := range idx {
			row = append(row, toRunesLower(rec[i], true))
		}
		rows = append(rows, row)
	}
}

func measure(rows [][][]rune, pattern []rune, method string) Result {
	res := Result{N: len(rows)}
	for _, row := range rows {
		for _, t := range row {
			res.Chars += len(t)
		}
	}
	timed := func(search func(t []rune, lps []int) int) float64 {
		count := 0
		start := time.Now()
		for k := 0; k < repeats; k++ {
			count = 0
			lps := buildLPS(pattern)
			for _, row := range rows {
				for _, t := range row {
					count += search(t, lps)
				}
			}
		}
		elapsed := time.Since(start)
		res.Matches = count
		return float64(elapsed.Nanoseconds()) / 1000 / repeats
	}
	if method != "recursive" {
		res.Iterative = timed(func(t []rune, lps []int) int { return len(kmpSearch(t, pattern, lps)) })
	}
	if method != "iterative" {
		res.Recursive = timed(func(t []rune, lps []int) int { return kmpRecursive(t, pattern, lps, 0, 0, 0) })
	}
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
	pattern := toRunesLower(req.FormValue("pattern"), true)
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
	rows, err := load(file)
	if err != nil || len(rows) == 0 {
		fail("CSV tidak bisa dibaca atau kosong.")
		return
	}
	slices.Sort(sizes)
	for i := range sizes {
		sizes[i] = min(sizes[i], len(rows))
	}
	measure(rows[:sizes[0]], pattern, method)
	results := []Result{}
	for _, n := range slices.Compact(sizes) {
		results = append(results, measure(rows[:n], pattern, method))
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"totalRows": len(rows), "results": results})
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
