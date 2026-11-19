package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadAccountsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.txt")
	if err := os.WriteFile(path, []byte("owner@example.test\n密码: test-secret\n取码地址: http://example.test/private\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	account, password, err := readAccountsFile(path)
	if err != nil || account != "owner@example.test" || password != "test-secret" {
		t.Fatal("did not parse account and password")
	}
	for _, content := range []string{
		"owner@example.test\n密码: \n", "owner@example.test\npassword: test-secret\n",
		"owner@example.test\n密码: test-secret\nother: unexpected\n", strings.Repeat("x", 4097),
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readAccountsFile(path); err == nil || strings.Contains(err.Error(), "test-secret") {
			t.Fatal("invalid file accepted or secret leaked")
		}
	}
}

func TestReadAccountsFileRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	link := filepath.Join(root, "accounts.txt")
	if err := os.WriteFile(target, []byte("owner@example.test\n密码: test-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, _, err := readAccountsFile(link); err == nil {
		t.Fatal("accepted symlink to credential file")
	}
}
