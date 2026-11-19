package main

import (
	"errors"
	"os"
	"strings"
	"unicode/utf8"
)

func readAccountsFile(path string) (string, string, error) {
	const invalid = "accounts-file must be a small regular UTF-8 file with one account and a password field"
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return "", "", errors.New(invalid)
	}
	data, err := os.ReadFile(path)
	if err != nil || !utf8.Valid(data) {
		return "", "", errors.New(invalid)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) < 2 || len(lines) > 3 {
		return "", "", errors.New(invalid)
	}
	account := strings.TrimSpace(lines[0])
	field := strings.TrimSuffix(lines[1], "\r")
	if !strings.HasPrefix(field, "密码:") || account == "" || strings.ContainsAny(account, "\r\n\t") {
		return "", "", errors.New(invalid)
	}
	password := strings.TrimLeft(strings.TrimPrefix(field, "密码:"), " \t")
	if password == "" {
		return "", "", errors.New(invalid)
	}
	if len(lines) == 3 && !strings.HasPrefix(strings.TrimSuffix(lines[2], "\r"), "取码地址:") {
		return "", "", errors.New(invalid)
	}
	return account, password, nil
}
