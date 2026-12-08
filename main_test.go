package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

func plain(s string) string { return ansi.ReplaceAllString(s, "") }

func TestSplitAddr(t *testing.T) {
	cases := []struct {
		in   string
		ip   string
		port int
	}{
		{"0100007F:0035", "127.0.0.1", 53},
		{"00000000:0016", "0.0.0.0", 22},
		{"00000000000000000000000001000000:0050", "::1", 80},
		{"00000000000000000000000000000000:1F90", "::", 8080},
	}
	for _, c := range cases {
		ip, port, ok := splitAddr(c.in)
		if !ok || port != c.port || ip.String() != c.ip {
			t.Errorf("splitAddr(%q) = %v, %d, %v; want %s, %d", c.in, ip, port, ok, c.ip, c.port)
		}
	}
	if _, _, ok := splitAddr("not-an-address"); ok {
		t.Error("splitAddr accepted garbage")
	}
}

func TestScopeOf(t *testing.T) {
	cases := []struct{ ip, want string }{
		{"0.0.0.0", "all interfaces"},
		{"::", "all interfaces"},
		{"127.0.0.1", "localhost"},
		{"::1", "localhost"},
		{"fe80::1", "link-local"},
		{"224.0.0.251", "multicast"},
		{"192.168.1.5", ""},
	}
	for _, c := range cases {
		if got := scopeOf(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("scopeOf(%s) = %q; want %q", c.ip, got, c.want)
		}
	}
}

// Sample rows shaped like /proc/net/tcp.
const sampleTable = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111
   1: 0100007F:1F90 0100007F:0050 01 00000000:00000000 00:00000000 00000000  1000        0 222
   2: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 333
`

func writeTable(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadSockets(t *testing.T) {
	path := writeTable(t, "table", sampleTable)

	tcp, err := readSockets("TCP", path)
	if err != nil {
		t.Fatal(err)
	}
	if len(tcp) != 1 || tcp[0].port != 53 || tcp[0].addr != "127.0.0.1" {
		t.Errorf("TCP rows = %v; want only the LISTEN on 127.0.0.1:53", tcp)
	}
	if tcp[0].inode != "111" {
		t.Errorf("inode = %q; want 111", tcp[0].inode)
	}
	if tcp[0].uid != "1000" {
		t.Errorf("uid = %q; want 1000", tcp[0].uid)
	}

	udp, err := readSockets("UDP", path)
	if err != nil {
		t.Fatal(err)
	}
	if len(udp) != 2 {
		t.Fatalf("UDP rows = %v; want the two sockets with no peer", udp)
	}
	if udp[1].port != 53 || udp[1].addr != "0.0.0.0" {
		t.Errorf("second UDP row = %v; want 0.0.0.0:53", udp[1])
	}
}

func TestReadTables(t *testing.T) {
	good := writeTable(t, "tcp", sampleTable)
	missing := filepath.Join(t.TempDir(), "absent")

	// No table at all must be an error, never an empty list.
	if _, _, err := readTables([]source{{"TCP", missing}}); err == nil {
		t.Error("readTables returned no error when nothing was readable")
	}

	rows, skipped, err := readTables([]source{{"TCP", good}, {"TCP", missing}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].port != 53 {
		t.Errorf("rows = %v; want one row on port 53", rows)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "absent") {
		t.Errorf("skipped = %v; want one entry naming the missing table", skipped)
	}
	if rows[0].owner == "" {
		t.Error("owner is empty; every row must name a process or a user")
	}
}

func TestRender(t *testing.T) {
	rows := []row{
		{proto: "UDP", port: 5353, addr: "0.0.0.0", fam: "IPv4", scope: "all interfaces", owner: "avahi"},
		{proto: "UDP", port: 53, addr: "127.0.0.53", fam: "IPv4", scope: "localhost", owner: "systemd-resolve"},
		{proto: "TCP", port: 22, addr: "::", fam: "IPv6", scope: "all interfaces", owner: "sshd"},
	}
	out := plain(render(rows))
	lines := strings.Split(out, "\n")

	if lines[0] != "  ports  3 open" {
		t.Errorf("first line = %q; want %q", lines[0], "  ports  3 open")
	}
	if strings.Index(out, "UDP") > strings.Index(out, "TCP") {
		t.Error("UDP must be printed before TCP")
	}
	for _, l := range lines {
		if strings.TrimRight(l, " ") != l {
			t.Errorf("line has trailing spaces: %q", l)
		}
	}

	// Each rule must span the widest line of its section.
	for i, l := range lines {
		if !strings.Contains(l, "─") {
			continue
		}
		rule := lipgloss.Width(l)
		widest := 0
		for _, m := range lines[i+1:] {
			if m == "" || strings.Contains(m, "─") {
				break
			}
			widest = max(widest, lipgloss.Width(m))
		}
		if rule != widest {
			t.Errorf("rule is %d wide, widest line of its section is %d", rule, widest)
		}
	}
}

func TestRenderEmpty(t *testing.T) {
	if got := plain(render(nil)); got != "  ports  no open ports" {
		t.Errorf("render(nil) = %q", got)
	}
}

func TestRunFlags(t *testing.T) {
	cases := []struct {
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{[]string{"-h"}, 0, "Usage: ports", ""},
		{[]string{"--help"}, 0, "Usage: ports", ""},
		{[]string{"-V"}, 0, "ports " + version, ""},
		{[]string{"--version"}, 0, "ports " + version, ""},
		{[]string{"extra"}, 2, "", `unexpected argument "extra"`},
		{[]string{"--bogus"}, 2, "", "not defined"},
	}
	for _, c := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(c.args, &stdout, &stderr); code != c.code {
			t.Errorf("run(%v) = %d; want %d", c.args, code, c.code)
		}
		if !strings.Contains(stdout.String(), c.stdout) {
			t.Errorf("run(%v) stdout = %q; want it to contain %q", c.args, stdout.String(), c.stdout)
		}
		if !strings.Contains(stderr.String(), c.stderr) {
			t.Errorf("run(%v) stderr = %q; want it to contain %q", c.args, stderr.String(), c.stderr)
		}
	}
}

func TestRunReportsUnreadableTables(t *testing.T) {
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		t.Skip("no /proc/net on this machine")
	}
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 0 {
		t.Fatalf("run(nil) = %d; want 0 (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "ports") {
		t.Errorf("stdout = %q; want the table", stdout.String())
	}
}
