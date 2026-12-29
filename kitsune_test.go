package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseMasscanLine(t *testing.T) {
	tests := []struct {
		name string
		line string
		ip   string
		ok   bool
	}{
		{"typical", "open tcp 21 203.0.113.7 1700000000", "203.0.113.7", true},
		{"surrounding spaces", "  open tcp 21 192.0.2.10 1700000001  \r\n", "192.0.2.10", true},
		{"trailing reason", "open tcp 21 198.51.100.2 1700000002 ftp", "198.51.100.2", true},
		{"wrong port", "open tcp 22 203.0.113.7 1700000000", "", false},
		{"wrong proto", "open udp 21 203.0.113.7 1700000000", "", false},
		{"closed", "closed tcp 21 203.0.113.7 1700000000", "", false},
		{"banner line", "banner tcp 21 203.0.113.7 1700000000 220 hello", "", false},
		{"not an ip", "open tcp 21 example.com 1700000000", "", false},
		{"ipv6 ignored", "open tcp 21 2001:db8::1 1700000000", "", false},
		{"empty", "", "", false},
		{"garbage", "hello world", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, ok := parseMasscanLine(tt.line)
			if ok != tt.ok || ip != tt.ip {
				t.Fatalf("parseMasscanLine(%q) = (%q, %v), want (%q, %v)", tt.line, ip, ok, tt.ip, tt.ok)
			}
		})
	}
}

func TestScanDBPersistsAndSkipsRanges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scanned.db")

	db, err := openScanDB(path)
	if err != nil {
		t.Fatalf("openScanDB: %v", err)
	}
	if db.contains("203.0.113.7") {
		t.Fatal("fresh database should not contain anything")
	}
	db.markScanned("203.0.113.7")
	db.markScanned("203.0.113.7") // duplicate mark must not write twice
	if !db.contains("203.0.113.7") {
		t.Fatal("marked IP should be present")
	}
	db.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read db: %v", err)
	}
	if strings.Count(string(data), "203.0.113.7") != 1 {
		t.Fatalf("expected exactly one ledger line, got %q", string(data))
	}

	// Add a hand-written CIDR, comment and invalid entry, then reload.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("# manual ranges\n10.0.0.0/8\nnot-an-ip\n192.0.2.5\n")
	f.Close()

	db2, err := openScanDB(path)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer db2.Close()

	for _, ip := range []string{"203.0.113.7", "10.1.2.3", "192.0.2.5"} {
		if !db2.contains(ip) {
			t.Errorf("expected %s to be recorded as scanned", ip)
		}
	}
	for _, ip := range []string{"11.1.2.3", "203.0.113.8"} {
		if db2.contains(ip) {
			t.Errorf("did not expect %s to be recorded as scanned", ip)
		}
	}
}

func TestDisabledScanDB(t *testing.T) {
	db, err := openScanDB("")
	if err != nil {
		t.Fatal(err)
	}
	db.markScanned("203.0.113.7")
	if db.contains("203.0.113.7") {
		t.Fatal("disabled database should never contain IPs")
	}
}

func TestIPListHelpers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(path, []byte("192.0.2.1\n192.0.2.2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// No trailing newline in this file: append must still start on a new line.
	if err := os.WriteFile(path, []byte("192.0.2.1\n192.0.2.2"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := appendIPsToFile([]string{"192.0.2.3", "192.0.2.4"}, path); err != nil {
		t.Fatal(err)
	}
	got, err := readIPList(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("after append got %v, want %v", got, want)
	}

	removeIPsFromFile([]string{"192.0.2.2", "192.0.2.4"}, path)
	got, _ = readIPList(path)
	if strings.Join(got, ",") != "192.0.2.1,192.0.2.3" {
		t.Fatalf("after remove got %v", got)
	}

	removeIPsFromFile([]string{"192.0.2.1", "192.0.2.3"}, path)
	data, _ := os.ReadFile(path)
	if len(data) != 0 {
		t.Fatalf("expected empty file after removing all IPs, got %q", data)
	}
}

func TestSummarizeMasscanStderr(t *testing.T) {
	raw := "Starting masscan\rrate: 1.00-kpps, 10.00% done\r[-] FAIL: permission denied\r    [hint] need to be root\rrate: 0.00-kpps\r"
	got := summarizeMasscanStderr(raw)
	if !strings.Contains(got, "permission denied") || !strings.Contains(got, "hint") {
		t.Fatalf("unexpected summary: %q", got)
	}
	if strings.Contains(got, "rate:") || strings.Contains(got, "\r") {
		t.Fatalf("status noise leaked into summary: %q", got)
	}
}
