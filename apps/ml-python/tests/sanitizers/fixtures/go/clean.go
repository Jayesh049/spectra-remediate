package clean

import (
	"errors"
	"path/filepath"
	"regexp"
)

var digitsOnly = regexp.MustCompile(`^[0-9]+$`)

func Base(p string) string {
	return filepath.Base(p)
}

func Digits(s string) (string, error) {
	if !digitsOnly.MatchString(s) {
		return "", errors.New("digits only")
	}
	return s, nil
}

func Leaky(s string) (out string) {
	if len(s) > 8 {
		out = s[:8]
		return
	}
	out = s
	return
}
