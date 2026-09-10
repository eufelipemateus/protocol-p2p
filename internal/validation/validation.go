package validation

import (
	"strings"
	"unicode/utf8"
)

func Service(s string) bool {
	if len(s) < 3 || len(s) > 128 || !utf8.ValidString(s) || !strings.Contains(s, "/") {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if len(p) < 1 || len(p) > 63 {
			return false
		}
		for _, c := range []byte(p) {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_') {
				return false
			}
		}
	}
	return true
}
func ASCII(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, c := range []byte(s) {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
