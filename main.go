// Command ports lists every open UDP and TCP port on this machine.
//
// It reads the kernel tables in /proc/net directly, so it needs no root and
// shells out to nothing. Output is rendered once with Bubble Tea in inline,
// non-interactive mode.
package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"sort"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/lipgloss"
)

var version = "1.0.0" // overridden at release time via -ldflags "-X main.version=..."

const usage = `Usage: ports [options]

List every open UDP and TCP port on this machine, UDP first.

Options:
  -h, --help     print this help and exit
  -V, --version  print the version and exit

Exit status: 0 on success, 1 on failure, 2 on usage error.
`

// gap separates table columns.
const gap = "  "

type row struct {
	proto string // "UDP" or "TCP"
	port  int
	addr  string
	fam   string // "IPv4" or "IPv6"
	scope string // "all interfaces", "localhost", …
	uid   string
	inode string
	owner string // process name, else the user owning the socket
}

type source struct{ proto, path string }

var kernelTables = []source{
	{"UDP", "/proc/net/udp"},
	{"UDP", "/proc/net/udp6"},
	{"TCP", "/proc/net/tcp"},
	{"TCP", "/proc/net/tcp6"},
}

var (
	udpColor = lipgloss.Color("#FBBF24") // amber
	tcpColor = lipgloss.Color("#22D3EE") // cyan
)

var (
	titleStyle = lipgloss.NewStyle().Bold(true)
	metaStyle  = lipgloss.NewStyle().Faint(true)
	portStyle  = lipgloss.NewStyle().Bold(true)
	famStyle   = lipgloss.NewStyle().Faint(true)
	ruleStyle  = lipgloss.NewStyle().Faint(true)
)

type model struct {
	rows []row
	out  io.Writer
	err  error
}

type written struct{ err error }

func (m model) Init() tea.Cmd {
	return func() tea.Msg {
		_, err := fmt.Fprintln(m.out, render(m.rows))
		return written{err}
	}
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	w, ok := msg.(written)
	if !ok {
		return m, nil
	}
	m.err = w.err
	return m, func() tea.Msg { return tea.Quit() }
}

func (m model) View() tea.View { return tea.View{} }

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ports", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var help, showVersion bool
	fs.BoolVar(&help, "h", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&showVersion, "V", false, "")
	fs.BoolVar(&showVersion, "version", false, "")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "ports: %v\n\n%s", err, usage)
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ports: unexpected argument %q\n\n%s", fs.Arg(0), usage)
		return 2
	}
	switch {
	case help:
		fmt.Fprint(stdout, usage)
		return 0
	case showVersion:
		fmt.Fprintf(stdout, "ports %s\n", version)
		return 0
	}

	rows, skipped, err := readTables(kernelTables)
	if err != nil {
		fmt.Fprintln(stderr, "ports:", err)
		return 1
	}
	for _, s := range skipped {
		fmt.Fprintln(stderr, "ports: warning: skipped", s)
	}

	// WithoutRenderer keeps the output plain text, so it survives pipes and
	// redirection. The framework still drives the run and hands back the model.
	p := tea.NewProgram(model{rows: rows, out: stdout},
		tea.WithInput(nil),
		tea.WithOutput(stdout),
		tea.WithoutRenderer(),
		tea.WithoutSignalHandler(),
		tea.WithoutCatchPanics())
	final, err := p.Run()
	if err != nil {
		fmt.Fprintln(stderr, "ports:", err)
		return 1
	}
	if m, ok := final.(model); ok && m.err != nil {
		fmt.Fprintln(stderr, "ports:", m.err)
		return 1
	}
	return 0
}

func render(rows []row) string {
	if len(rows) == 0 {
		return "  " + titleStyle.Render("ports") + gap + metaStyle.Render("no open ports")
	}

	// Column width is the widest of the title and every cell in it.
	col := func(title string, cell func(row) string) int {
		w := lipgloss.Width(title)
		for _, r := range rows {
			w = max(w, lipgloss.Width(cell(r)))
		}
		return w
	}
	portW := col("PORT", func(r row) string { return strconv.Itoa(r.port) })
	addrW := col("ADDRESS", func(r row) string { return r.addr })
	famW := col("FAMILY", func(r row) string { return r.fam })
	scopeW := col("SCOPE", func(r row) string { return r.scope })

	var udp, tcp []row
	for _, r := range rows {
		if r.proto == "UDP" {
			udp = append(udp, r)
		} else {
			tcp = append(tcp, r)
		}
	}

	var b strings.Builder
	b.WriteString("  " + titleStyle.Render("ports") +
		gap + metaStyle.Render(fmt.Sprintf("%d open", len(rows))) + "\n")

	section := func(name string, color lipgloss.TerminalColor, rs []row) {
		if len(rs) == 0 {
			return
		}
		lines := []string{
			pad("PORT", portW, true) + gap + pad("ADDRESS", addrW, false) +
				gap + pad("FAMILY", famW, false) + gap + pad("SCOPE", scopeW, false) + gap + "OWNER",
		}
		for _, r := range rs {
			lines = append(lines,
				portStyle.Render(pad(strconv.Itoa(r.port), portW, true))+gap+
					pad(r.addr, addrW, false)+gap+
					famStyle.Render(pad(r.fam, famW, false))+gap+
					famStyle.Render(pad(r.scope, scopeW, false))+gap+
					r.owner)
		}
		// The rule spans the widest line of the section.
		w := 0
		for _, l := range lines {
			w = max(w, lipgloss.Width(l))
		}

		b.WriteString("\n")
		b.WriteString("  " + lipgloss.NewStyle().Bold(true).Foreground(color).Render(name) +
			gap + metaStyle.Render(strconv.Itoa(len(rs))) + "\n")
		b.WriteString("  " + ruleStyle.Render(strings.Repeat("─", w)) + "\n")
		b.WriteString("  " + metaStyle.Render(lines[0]) + "\n")
		for _, l := range lines[1:] {
			b.WriteString("  " + l + "\n")
		}
	}
	section("UDP", udpColor, udp)
	section("TCP", tcpColor, tcp)

	return strings.TrimRight(b.String(), "\n")
}

// pad grows s to width w, measuring display columns rather than bytes so
// non-ASCII process names still line up.
func pad(s string, w int, right bool) string {
	n := w - lipgloss.Width(s)
	if n <= 0 {
		return s
	}
	if right {
		return strings.Repeat(" ", n) + s
	}
	return s + strings.Repeat(" ", n)
}

// readTables reads every socket table and returns the open sockets sorted by
// port, plus one message per table that could not be read. It fails only when
// no table at all was readable, so a machine without /proc gets an error
// instead of an empty list.
func readTables(sources []source) ([]row, []string, error) {
	seen := make(map[string]bool)
	var rows []row
	var skipped []string
	var firstErr error
	read := 0

	for _, src := range sources {
		found, err := readSockets(src.proto, src.path)
		if err != nil {
			firstErr = err
			skipped = append(skipped, fmt.Sprintf("%s: %v", src.path, err))
			continue
		}
		read++
		for _, r := range found {
			key := r.proto + "|" + r.addr + "|" + strconv.Itoa(r.port)
			if seen[key] {
				continue
			}
			seen[key] = true
			rows = append(rows, r)
		}
	}
	if read == 0 {
		return nil, nil, fmt.Errorf("cannot read any socket table: %w", firstErr)
	}

	// render splits by protocol, so ordering here only needs to be port, then address.
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].port != rows[j].port {
			return rows[i].port < rows[j].port
		}
		return rows[i].addr < rows[j].addr
	})

	owners := socketOwners()
	for i := range rows {
		rows[i].owner = owners[rows[i].inode]
		if rows[i].owner == "" {
			rows[i].owner = userName(rows[i].uid)
		}
	}
	return rows, skipped, nil
}

// scopeOf says in plain words what an address is reachable from.
func scopeOf(ip net.IP) string {
	switch {
	case ip.IsUnspecified():
		return "all interfaces"
	case ip.IsLoopback():
		return "localhost"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	case ip.IsMulticast():
		return "multicast"
	}
	return ""
}

func userName(uid string) string {
	u, err := user.LookupId(uid)
	if err != nil {
		return "uid " + uid
	}
	return u.Username
}

// socketOwners maps socket inodes to process names by walking /proc/*/fd.
//
// shortcut: the kernel only lets us read our own processes' fds. For the rest
// we fall back to the socket's uid, so the row shows the user instead; running
// as root fills in the process name too.
func socketOwners() map[string]string {
	owners := make(map[string]string)
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	for _, p := range procs {
		pid := p.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		fds, err := os.ReadDir("/proc/" + pid + "/fd")
		if err != nil {
			continue
		}
		name := ""
		for _, fd := range fds {
			target, err := os.Readlink("/proc/" + pid + "/fd/" + fd.Name())
			if err != nil {
				continue
			}
			inode, ok := strings.CutPrefix(target, "socket:[")
			if !ok {
				continue
			}
			inode = strings.TrimSuffix(inode, "]")
			if _, seen := owners[inode]; seen {
				continue
			}
			if name == "" {
				if comm, err := os.ReadFile("/proc/" + pid + "/comm"); err == nil {
					name = strings.TrimSpace(string(comm))
				}
			}
			owners[inode] = name
		}
	}
	return owners
}

// readSockets parses one /proc/net table. TCP keeps only listeners; UDP keeps
// only sockets with no peer, which are the bound (open) ones.
func readSockets(proto, path string) ([]row, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var rows []row
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		if proto == "TCP" && fields[3] != "0A" { // 0A == LISTEN
			continue
		}
		ip, port, ok := splitAddr(fields[1])
		if !ok || port == 0 {
			continue
		}
		if proto == "UDP" {
			if _, peer, ok := splitAddr(fields[2]); !ok || peer != 0 {
				continue
			}
		}
		fam := "IPv6"
		if ip.To4() != nil {
			fam = "IPv4"
		}
		rows = append(rows, row{
			proto: proto,
			port:  port,
			addr:  ip.String(),
			fam:   fam,
			scope: scopeOf(ip),
			uid:   fields[7],
			inode: fields[9],
		})
	}
	return rows, sc.Err()
}

// splitAddr decodes a /proc/net "HEXADDR:HEXPORT" pair. IPv4 is one 32-bit
// little-endian word; IPv6 is four of them, in order.
func splitAddr(s string) (net.IP, int, bool) {
	hexIP, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, false
	}
	p, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return nil, 0, false
	}

	switch len(hexIP) {
	case 8:
		v, err := strconv.ParseUint(hexIP, 16, 32)
		if err != nil {
			return nil, 0, false
		}
		return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24)), int(p), true
	case 32:
		ip := make(net.IP, net.IPv6len)
		for i := range 4 {
			v, err := strconv.ParseUint(hexIP[i*8:i*8+8], 16, 32)
			if err != nil {
				return nil, 0, false
			}
			binary.LittleEndian.PutUint32(ip[i*4:], uint32(v))
		}
		return ip, int(p), true
	}
	return nil, 0, false
}
