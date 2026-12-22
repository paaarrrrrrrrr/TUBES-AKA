package main

import "strings"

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

func kmpRecursive(text, pattern []rune, lps []int, i, j, count int) int {
	if i >= len(text) {
		return count
	}
	if text[i] == pattern[j] {
		i++
		j++
		if j == len(pattern) {
			count++
			j = lps[j-1]
		}
	} else if j != 0 {
		j = lps[j-1]
	} else {
		i++
	}
	return kmpRecursive(text, pattern, lps, i, j, count)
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
