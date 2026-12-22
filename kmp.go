package main

import "strings"

func buildLPS(pattern []rune) []int {
	lps := make([]int, len(pattern))
	length, i := 0, 1
	for i < len(pattern) {
		if pattern[i] == pattern[length] {
			length++
			lps[i] = length
			i++
		} else if length != 0 {
			length = lps[length-1]
		} else {
			i++
		}
	}
	return lps
}

func kmpIterative(text, pattern []rune, lps []int) int {
	i, j, count := 0, 0, 0
	for i < len(text) {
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
	}
	return count
}

func kmpRecursive(text, pattern []rune, lps []int) int {
	return kmpStep(text, pattern, lps, 0, 0, 0)
}

func kmpStep(text, pattern []rune, lps []int, i, j, count int) int {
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
	return kmpStep(text, pattern, lps, i, j, count)
}

func lowerRunes(s string) []rune {
	return []rune(strings.ToLower(s))
}

func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
