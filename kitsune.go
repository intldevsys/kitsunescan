package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jlaffaye/ftp"
)

type ScanResult struct {
	IP       string
	FilePath string
}

type scanConfig struct {
	includes []string
	excludes []string
	maxDepth int
	ipFile   string
}

const (
	// liveBatchSize is the number of IP/endpoint entries kept stocked in ips.txt while -livescan runs.
	liveBatchSize = 10000
	// maxFilesPerIP is the per-endpoint cap before kitsune moves on to the next discovered target.
	maxFilesPerIP = 8000
	ftpPort       = 21
)

var (
	fileMu        sync.Mutex
	resultsFile   *os.File
	resultCount   atomic.Int64
	activeScans   = make(map[string]context.CancelFunc)
	activeScansMu sync.Mutex
	pauseMu       sync.RWMutex
	paused        bool
	fileIPMu      sync.Mutex //Mutex for IP file operations
)

func initResultsFile() {
	var err error
	resultsFile, err = os.OpenFile("results.txt", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatalf("Error opening results file: %v", err)
	}
}

// ---------------------------------------------------------------------------
// IP list helpers (ips.txt)
// ---------------------------------------------------------------------------

func readIPList(filePath string) ([]string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var ips []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		ip := strings.TrimSpace(scanner.Text())
		if ip != "" {
			ips = append(ips, ip)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return ips, nil
}

// writeIPFileLocked rewrites the IP list. Caller must hold fileIPMu.
func writeIPFileLocked(filePath string, lines []string) error {
	var content string
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}
	return os.WriteFile(filePath, []byte(content), 0644)
}

func endpointsFileLines(eps []Endpoint, explicit bool) []string {
	lines := make([]string, 0, len(eps))
	for _, ep := range eps {
		lines = append(lines, ep.FileLine(explicit))
	}
	return lines
}

// removeIPsFromFile removes every entry in the given slice with a single rewrite.
func removeIPsFromFile(entries []string, filePath string) {
	if len(entries) == 0 {
		return
	}

	fileIPMu.Lock()
	defer fileIPMu.Unlock()

	file, err := os.Open(filePath)
	if err != nil {
		log.Printf("Error opening IP file: %v", err)
		return
	}

	remove := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		remove[entry] = struct{}{}
	}

	var remaining []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		existing := strings.TrimSpace(scanner.Text())
		if existing == "" {
			continue
		}
		if _, drop := remove[existing]; !drop {
			remaining = append(remaining, existing)
		}
	}
	scanErr := scanner.Err()
	file.Close()

	if scanErr != nil {
		log.Printf("Error reading IP file: %v", scanErr)
		return
	}

	if err := writeIPFileLocked(filePath, remaining); err != nil {
		log.Printf("Error writing IP file: %v", err)
	}
}

// MODIFICATION: Function to remove IP from ips.txt
func removeIPFromFile(ip, filePath string) {
	removeIPsFromFile([]string{ip}, filePath)
}

// appendIPsToFile appends entries to ips.txt, adding a separating newline if needed.
func appendIPsToFile(entries []string, filePath string) error {
	if len(entries) == 0 {
		return nil
	}

	fileIPMu.Lock()
	defer fileIPMu.Unlock()

	f, err := os.OpenFile(filePath, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	var b strings.Builder
	if info, statErr := f.Stat(); statErr == nil && info.Size() > 0 {
		last := make([]byte, 1)
		if _, readErr := f.ReadAt(last, info.Size()-1); readErr == nil && last[0] != '\n' {
			b.WriteByte('\n')
		}
	}
	for _, entry := range entries {
		b.WriteString(entry)
		b.WriteByte('\n')
	}
	_, err = f.WriteString(b.String())
	return err
}

// ---------------------------------------------------------------------------
// Persistent scanned-endpoint / range ledger
// ---------------------------------------------------------------------------

// scanDB is an append-only ledger of endpoints/ranges already enumerated.
// FTP/21 keeps the historical bare-IP key; everything else uses ip:port[/udp].
// One entry per line; blank lines and '#' comments are ignored. CIDR entries
// such as "10.0.0.0/8" may be added by hand to skip whole ranges for every service.
type scanDB struct {
	mu   sync.Mutex
	path string
	file *os.File
	ips  map[string]struct{}
	nets []*net.IPNet
}

func canonicalIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if p := net.ParseIP(ip); p != nil {
		return p.String()
	}
	return ip
}

func openScanDB(path string) (*scanDB, error) {
	db := &scanDB{path: path, ips: make(map[string]struct{})}
	if path == "" {
		return db, nil
	}

	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("reading scan database %s: %w", path, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "/") {
			if _, network, err := net.ParseCIDR(line); err == nil {
				db.nets = append(db.nets, network)
				continue
			}
		}
		key, ok := canonicalLedgerKey(line)
		if !ok {
			log.Printf("Ignoring invalid IP/endpoint %q in %s", line, path)
			continue
		}
		db.ips[key] = struct{}{}
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, fmt.Errorf("opening scan database %s: %w", path, err)
	}
	db.file = f
	return db, nil
}

func (db *scanDB) enabled() bool {
	return db != nil && db.path != ""
}

// contains reports whether the endpoint (or legacy bare FTP IP) was already
// scanned, either directly or because its IP falls in a recorded CIDR range.
func (db *scanDB) contains(key string) bool {
	if !db.enabled() {
		return false
	}
	key = strings.TrimSpace(key)
	if canon, ok := canonicalLedgerKey(key); ok {
		key = canon
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if _, ok := db.ips[key]; ok {
		return true
	}
	if len(db.nets) > 0 {
		if p := net.ParseIP(ledgerKeyHost(key)); p != nil {
			for _, network := range db.nets {
				if network.Contains(p) {
					return true
				}
			}
		}
	}
	return false
}

// markScanned records an endpoint as completed. Writes go straight to the OS
// so a crash or kill only loses marks that were never written.
func (db *scanDB) markScanned(key string) {
	if !db.enabled() {
		return
	}
	if canon, ok := canonicalLedgerKey(key); ok {
		key = canon
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if _, ok := db.ips[key]; ok {
		return
	}
	db.ips[key] = struct{}{}
	if db.file != nil {
		if _, err := fmt.Fprintln(db.file, key); err != nil {
			log.Printf("Error writing scan database: %v", err)
		}
	}
}

func (db *scanDB) Close() {
	if db == nil {
		return
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.file != nil {
		db.file.Sync()
		db.file.Close()
		db.file = nil
	}
}

// ---------------------------------------------------------------------------
// FTP enumeration (unchanged behaviour)
// ---------------------------------------------------------------------------

func writeToFile(result ScanResult) {
	fileMu.Lock()
	defer fileMu.Unlock()

	_, err := fmt.Fprintf(resultsFile, "[%s] %s\n", result.IP, result.FilePath)
	if err != nil {
		log.Printf("Error writing to results file: %v", err)
	}
	resultsFile.Sync()
	resultCount.Add(1)
}

func waitIfPaused(ctx context.Context) {
	for {
		pauseMu.RLock()
		p := paused
		pauseMu.RUnlock()
		if !p {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func scanFTPService(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	scanFTP(scanCtx, cancel, ep, cfg, em)
}

func scanFTP(ctx context.Context, cancel context.CancelFunc, ep Endpoint, cfg *scanConfig, em *emitter) {
	ip := ep.IP
	include, exclude, maxDepth := cfg.includes, cfg.excludes, cfg.maxDepth
	defer cancel() // Ensure context is canceled when function exits

	addr := ep.Addr()
	conn, err := ftp.Dial(addr, ftp.DialWithContext(ctx), ftp.DialWithTimeout(5*time.Second))
	if err != nil {
		log.Printf("Error connecting to %s: %v", ip, err)
		return
	}
	defer conn.Quit()

	if err = conn.Login("anonymous", "anonymous"); err != nil {
		log.Printf("Login failed for %s: %v", ip, err)
		return
	}

	var recursiveScan func(ctx context.Context, path string, depth int)
	recursiveScan = func(ctx context.Context, path string, depth int) {
		if depth > maxDepth {
			return
		}
		waitIfPaused(ctx)
		select {
		case <-ctx.Done():
			return
		default:
		}

		entries, err := conn.List(path)
		if err != nil {
			return
		}

		for _, entry := range entries {
			waitIfPaused(ctx)
			select {
			case <-ctx.Done():
				return
			default:
			}

			fullPath := strings.TrimRight(path, "/") + "/" + entry.Name
			if entry.Type == ftp.EntryTypeFolder {
				recursiveScan(ctx, fullPath, depth+1)
			} else if entry.Type == ftp.EntryTypeFile {
				valid := true
				if len(include) > 0 {
					valid = false
					for _, ext := range include {
						if strings.HasSuffix(entry.Name, ext) {
							valid = true
							break
						}
					}
				}
				if valid && len(exclude) > 0 {
					for _, ext := range exclude {
						if strings.HasSuffix(entry.Name, ext) {
							valid = false
							break
						}
					}
				}

				if valid {
					// Check 8,000-result cap before emitting (emitter enforces it).
					if !em.Emit(fullPath) {
						cancel()
						return
					}
				}
			}
		}
	}

	recursiveScan(ctx, "/", 0)
}

// ---------------------------------------------------------------------------
// masscan stream parsing
// ---------------------------------------------------------------------------

type masscanOpen struct {
	IP    string
	Proto string
	Port  int
}

// parseMasscanOpen parses a masscan list-format line:
//
//	open tcp 21 203.0.113.7 1700000000
//	open udp 161 203.0.113.8 1700000001
func parseMasscanOpen(line string) (masscanOpen, bool) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 4 || fields[0] != "open" {
		return masscanOpen{}, false
	}
	proto := strings.ToLower(fields[1])
	if proto != "tcp" && proto != "udp" {
		return masscanOpen{}, false
	}
	port, err := strconv.Atoi(fields[2])
	if err != nil || port < 1 || port > 65535 {
		return masscanOpen{}, false
	}
	ip := net.ParseIP(fields[3])
	if ip == nil {
		return masscanOpen{}, false
	}
	v4 := ip.To4()
	if v4 == nil {
		return masscanOpen{}, false
	}
	return masscanOpen{IP: v4.String(), Proto: proto, Port: port}, true
}

// parseMasscanLine is the legacy FTP/21-only helper (kept for tests/tools).
func parseMasscanLine(line string) (string, bool) {
	open, ok := parseMasscanOpen(line)
	if !ok || open.Proto != "tcp" || open.Port != ftpPort {
		return "", false
	}
	return open.IP, true
}

// tailBuffer keeps the last max bytes written to it (masscan's stderr status).
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func newTailBuffer(max int) *tailBuffer {
	return &tailBuffer{max: max}
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}

func summarizeMasscanStderr(s string) string {
	s = strings.ReplaceAll(s, "\r", "\n")
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "rate:") {
			continue
		}
		lines = append(lines, line)
	}
	if len(lines) > 4 {
		lines = lines[len(lines)-4:]
	}
	return strings.Join(lines, " | ")
}

type masscanProcess struct {
	cmd    *exec.Cmd
	stdout io.ReadCloser
	stderr *tailBuffer
	args   []string
}

func startMasscan(ctx context.Context, rate int, portSpec string) (*masscanProcess, error) {
	args := []string{
		"-p", portSpec,
		"--range", "0.0.0.0-255.255.255.255",
		"--exclude", "255.255.255.255", // masscan requires an explicit exclude as confirmation for a full-range scan
		"--rate", strconv.Itoa(rate),
		"-oL", "-",
	}
	cmd := exec.CommandContext(ctx, "masscan", args...)
	// Put masscan in its own process group so canceling kitsune also cancels
	// masscan (and anything it may spawn) rather than leaving it scanning.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
	cmd.WaitDelay = 2 * time.Second

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("masscan stdout pipe: %w", err)
	}
	tail := newTailBuffer(32 * 1024)
	cmd.Stderr = tail

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("could not start masscan: %w", err)
	}
	return &masscanProcess{cmd: cmd, stdout: stdout, stderr: tail, args: args}, nil
}

type liveStats struct {
	rawFound       atomic.Int64
	alreadyScanned atomic.Int64
}

// streamResults reads masscan's list output and forwards only endpoints whose
// service is selected and which are not already in the scan ledger.
func (m *masscanProcess) streamResults(ctx context.Context, out chan<- Endpoint, db *scanDB, stats *liveStats, sel *selection) {
	defer close(out)

	emitted := make(map[string]struct{})
	scanner := bufio.NewScanner(m.stdout)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		open, ok := parseMasscanOpen(scanner.Text())
		if !ok {
			continue
		}
		def := sel.lookup(open.Proto, open.Port)
		if def == nil {
			continue
		}
		ep := Endpoint{IP: open.IP, Port: open.Port, Proto: open.Proto, Svc: def}
		key := ep.LedgerKey()
		if _, dup := emitted[key]; dup {
			continue
		}
		emitted[key] = struct{}{}
		stats.rawFound.Add(1)
		if db.contains(key) {
			stats.alreadyScanned.Add(1)
			continue
		}
		select {
		case out <- ep:
		case <-ctx.Done():
			return
		}
	}
	if err := scanner.Err(); err != nil && ctx.Err() == nil {
		liveLog("error reading masscan output: %v", err)
	}
}

// ---------------------------------------------------------------------------
// -livescan coordinator
// ---------------------------------------------------------------------------

func liveLog(format string, args ...any) {
	log.Printf("[livescan] "+format, args...)
}

// prepareLiveIPList reads existing ips.txt entries, drops blanks, duplicates
// and already-scanned endpoints, and writes the normalized pending list back.
func prepareLiveIPList(filePath string, db *scanDB, sel *selection) ([]Endpoint, error) {
	fileIPMu.Lock()
	defer fileIPMu.Unlock()

	var pending []Endpoint
	seen := make(map[string]struct{})
	dropped := 0
	if data, err := os.ReadFile(filePath); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			ep, ok := sel.parseEndpointLine(line)
			if !ok {
				dropped++
				continue
			}
			key := ep.LedgerKey()
			if _, dup := seen[key]; dup {
				dropped++
				continue
			}
			if db.contains(key) {
				dropped++
				continue
			}
			seen[key] = struct{}{}
			pending = append(pending, ep)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("reading IP list: %w", err)
	}

	if err := writeIPFileLocked(filePath, endpointsFileLines(pending, sel.explicit)); err != nil {
		return nil, fmt.Errorf("writing IP list: %w", err)
	}
	if dropped > 0 {
		liveLog("dropped %d blank/duplicate/invalid/already-scanned entries from %s", dropped, filePath)
	}
	return pending, nil
}

type liveCoordinator struct {
	ctx   context.Context
	cfg   scanConfig
	db    *scanDB
	sel   *selection
	stats *liveStats

	resultCh   chan<- ScanResult
	discovered <-chan Endpoint
	freedCh    chan string

	queue           []Endpoint
	queued          map[string]struct{}
	seen            map[string]struct{}
	pending         int // entries currently in ips.txt, i.e. scheduled but not finished
	completed       int
	discoveryClosed bool
	lastRefillLog   time.Time
}

// launch starts one endpoint probe. When it finishes it reports its ips.txt
// line back to the coordinator, which removes it and refills from masscan.
func (c *liveCoordinator) launch(ep Endpoint) {
	key := ep.LedgerKey()
	fileLine := ep.FileLine(c.sel.explicit)
	go func() {
		scanCtx, cancel := context.WithCancel(c.ctx)
		activeScansMu.Lock()
		activeScans[key] = cancel
		activeScansMu.Unlock()

		scanEndpoint(scanCtx, ep, &c.cfg, c.resultCh)

		// Only a probe that finished while kitsune was not shutting down counts
		// as enumerated; interrupted in-flight endpoints are retried next run.
		if c.ctx.Err() == nil {
			c.db.markScanned(key)
		}

		activeScansMu.Lock()
		delete(activeScans, key)
		activeScansMu.Unlock()

		select {
		case c.freedCh <- fileLine:
		case <-c.ctx.Done():
		}
	}()
}

func (c *liveCoordinator) enqueue(ep Endpoint) {
	key := ep.LedgerKey()
	if _, ok := c.seen[key]; ok {
		return
	}
	if _, ok := c.queued[key]; ok {
		return
	}
	if c.db.contains(key) {
		return
	}
	c.queued[key] = struct{}{}
	c.queue = append(c.queue, ep)
}

// refill tops ips.txt back up to liveBatchSize whenever it drops below that,
// using endpoints already parsed from the masscan stream.
func (c *liveCoordinator) refill() {
	if c.pending >= liveBatchSize || len(c.queue) == 0 {
		return
	}

	need := liveBatchSize - c.pending
	batch := make([]Endpoint, 0, min(need, len(c.queue)))
	lines := make([]string, 0, min(need, len(c.queue)))
	for len(batch) < need && len(c.queue) > 0 {
		ep := c.queue[0]
		c.queue = c.queue[1:]
		key := ep.LedgerKey()
		delete(c.queued, key)
		if _, ok := c.seen[key]; ok {
			continue
		}
		if c.db.contains(key) {
			continue
		}
		c.seen[key] = struct{}{}
		batch = append(batch, ep)
		lines = append(lines, ep.FileLine(c.sel.explicit))
	}
	if len(c.queue) == 0 {
		c.queue = nil
	}
	if len(batch) == 0 {
		return
	}

	if err := appendIPsToFile(lines, c.cfg.ipFile); err != nil {
		log.Printf("Error appending to IP file %s: %v", c.cfg.ipFile, err)
	}
	c.pending += len(batch)
	for _, ep := range batch {
		c.launch(ep)
	}

	now := time.Now()
	if len(batch) >= liveBatchSize/2 || now.Sub(c.lastRefillLog) >= 2*time.Second {
		c.lastRefillLog = now
		liveLog("added %d entries to %s (pending=%d buffered=%d)", len(batch), c.cfg.ipFile, c.pending, len(c.queue))
	}
}

// drainFreed batches every completion that is ready right now into one
// ips.txt rewrite, avoiding a full rewrite per endpoint during bursts.
func (c *liveCoordinator) drainFreed(first string) {
	batch := []string{first}
	c.pending--
	c.completed++
	for len(batch) < liveBatchSize {
		select {
		case line := <-c.freedCh:
			batch = append(batch, line)
			c.pending--
			c.completed++
		default:
			removeIPsFromFile(batch, c.cfg.ipFile)
			return
		}
	}
	removeIPsFromFile(batch, c.cfg.ipFile)
}

func (c *liveCoordinator) logStatus(prefix string) {
	raw := c.stats.rawFound.Load()
	skipped := c.stats.alreadyScanned.Load()
	msg := fmt.Sprintf("services=%s found=%d skipped(scanned)=%d | ips.txt=%d | buffered=%d | completed=%d | results=%d",
		c.sel.names, raw, skipped, c.pending, len(c.queue), c.completed, resultCount.Load())
	if prefix != "" {
		liveLog("%s: %s", prefix, msg)
	} else {
		liveLog("%s", msg)
	}
}

func (c *liveCoordinator) run(initial []Endpoint) {
	c.queued = make(map[string]struct{})
	c.seen = make(map[string]struct{}, len(initial)+liveBatchSize)
	c.freedCh = make(chan string, liveBatchSize)

	c.pending = len(initial)
	for _, ep := range initial {
		c.seen[ep.LedgerKey()] = struct{}{}
		c.launch(ep)
	}
	if len(initial) > 0 {
		liveLog("resuming with %d existing entries from %s", len(initial), c.cfg.ipFile)
	}
	c.refill()
	c.lastRefillLog = time.Now()
	c.logStatus("started")

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		if c.ctx.Err() != nil {
			c.logStatus("stopping")
			return
		}
		if c.discoveryClosed && len(c.queue) == 0 && c.pending == 0 {
			return
		}

		select {
		case <-c.ctx.Done():
			c.logStatus("stopping")
			return
		case line := <-c.freedCh:
			c.drainFreed(line)
			c.refill()
		case ep, ok := <-c.discovered:
			if !ok {
				c.discovered = nil
				c.discoveryClosed = true
				liveLog("masscan stream ended; draining %d buffered entries and %d active scans", len(c.queue), c.pending)
				continue
			}
			c.enqueue(ep)
			c.refill()
		case <-ticker.C:
			c.logStatus("")
		}
	}
}

// runLive starts masscan for every selected service port, streams discoveries
// into the coordinator, and keeps ips.txt stocked at liveBatchSize.
func runLive(ctx context.Context, cfg scanConfig, db *scanDB, rate int, sel *selection, resultCh chan<- ScanResult) error {
	initial, err := prepareLiveIPList(cfg.ipFile, db, sel)
	if err != nil {
		return err
	}

	proc, err := startMasscan(ctx, rate, sel.portSpec)
	if err != nil {
		return err
	}
	liveLog("starting: masscan %s", strings.Join(proc.args, " "))
	liveLog("masscan will scan the full IPv4 space for %s; kitsune keeps %d entries loaded in %s", sel.describe(), liveBatchSize, cfg.ipFile)

	stats := &liveStats{}
	discovered := make(chan Endpoint, 1024)
	masscanDone := make(chan error, 1)

	go func() {
		proc.streamResults(ctx, discovered, db, stats, sel)
		err := proc.cmd.Wait()
		masscanDone <- err
	}()

	coord := &liveCoordinator{
		ctx:        ctx,
		cfg:        cfg,
		db:         db,
		sel:        sel,
		stats:      stats,
		resultCh:   resultCh,
		discovered: discovered,
	}
	coord.run(initial)

	waitErr := <-masscanDone
	if ctx.Err() != nil {
		// User canceled: CommandContext already signaled masscan's process
		// group; Wait above confirms it is gone.
		liveLog("masscan stopped; completed=%d results=%d", coord.completed, resultCount.Load())
		return nil
	}
	if waitErr != nil {
		tail := summarizeMasscanStderr(proc.stderr.String())
		if strings.Contains(strings.ToLower(tail), "permission denied") {
			return fmt.Errorf("masscan failed (%v): %s\nmasscan needs raw-socket privileges: run kitsune with sudo, or grant masscan: sudo setcap cap_net_raw,cap_net_admin+ep $(command -v masscan)", waitErr, tail)
		}
		if tail != "" {
			return fmt.Errorf("masscan failed (%v): %s", waitErr, tail)
		}
		return fmt.Errorf("masscan failed: %v", waitErr)
	}

	liveLog("complete: found=%d already-scanned=%d | completed=%d | results=%d",
		stats.rawFound.Load(), stats.alreadyScanned.Load(), coord.completed, resultCount.Load())
	return nil
}

// ---------------------------------------------------------------------------
// Static ips.txt mode (original behaviour, plus optional service endpoints)
// ---------------------------------------------------------------------------

func scanEndpoint(ctx context.Context, ep Endpoint, cfg *scanConfig, resultCh chan<- ScanResult) {
	em := newEmitter(ctx, ep, resultCh)
	// A forged/truncated reply must only skip this endpoint, never crash the run.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("Skipping %s (%s): malformed reply recovered: %v", ep.Addr(), ep.Svc.Name, r)
		}
	}()
	ep.Svc.Scan(ctx, ep, cfg, em)
}

func runStatic(ctx context.Context, cfg scanConfig, db *scanDB, sel *selection, resultCh chan<- ScanResult) error {
	raw, err := readIPList(cfg.ipFile)
	if err != nil {
		return fmt.Errorf("failed to open IP list file: %w", err)
	}

	var eps []Endpoint
	seen := make(map[string]struct{}, len(raw))
	for _, line := range raw {
		ep, ok := sel.parseEndpointLine(line)
		if !ok {
			continue
		}
		key := ep.LedgerKey()
		if _, dup := seen[key]; dup {
			continue
		}
		if db.contains(key) {
			continue
		}
		seen[key] = struct{}{}
		eps = append(eps, ep)
	}
	normalized := endpointsFileLines(eps, sel.explicit)
	if strings.Join(epsFileComparable(raw), "\n") != strings.Join(epsFileComparable(normalized), "\n") {
		fileIPMu.Lock()
		if err := writeIPFileLocked(cfg.ipFile, normalized); err != nil {
			log.Printf("Error writing IP file: %v", err)
		}
		fileIPMu.Unlock()
	}

	var wg sync.WaitGroup
	for _, ep := range eps {
		key := ep.LedgerKey()
		fileLine := ep.FileLine(sel.explicit)
		scanCtx, cancel := context.WithCancel(ctx)
		activeScansMu.Lock()
		activeScans[key] = cancel
		activeScansMu.Unlock()

		wg.Add(1)
		go func(ep Endpoint, key, fileLine string, scanCtx context.Context, cancel context.CancelFunc) {
			defer wg.Done()
			scanEndpoint(scanCtx, ep, &cfg, resultCh)

			if ctx.Err() == nil {
				db.markScanned(key)
			}

			activeScansMu.Lock()
			delete(activeScans, key)
			activeScansMu.Unlock()

			// Remove entry from file whether probe completed or was stopped manually
			if ctx.Err() == nil {
				removeIPsFromFile([]string{fileLine}, cfg.ipFile)
			}
		}(ep, key, fileLine, scanCtx, cancel)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return nil
	}
}

func epsFileComparable(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = strings.TrimSpace(l)
	}
	return out
}

// ---------------------------------------------------------------------------
// Terminal commands
// ---------------------------------------------------------------------------

func cancelActiveScans(input string) int {
	target := strings.TrimSpace(input)
	if target == "" {
		return 0
	}
	targetKey, hasKey := canonicalLedgerKey(target)
	targetHost := canonicalIP(target)

	activeScansMu.Lock()
	defer activeScansMu.Unlock()
	canceled := 0
	for key, cancel := range activeScans {
		match := (hasKey && key == targetKey) || (net.ParseIP(targetHost) != nil && ledgerKeyHost(key) == targetHost)
		if match {
			cancel()
			delete(activeScans, key)
			canceled++
		}
	}
	return canceled
}

func startInputHandler(ctx context.Context) {
	go func() {
		inputReader := bufio.NewReader(os.Stdin)
		for {
			fmt.Print("Enter command (p to pause/resume, - to remove IP): ")
			line, err := inputReader.ReadString('\n')
			if err != nil {
				if !errors.Is(err, io.EOF) && ctx.Err() == nil {
					log.Printf("Error reading input: %v", err)
				}
				return
			}
			cmd := strings.TrimSpace(line)
			if cmd == "p" {
				pauseMu.Lock()
				if !paused {
					paused = true
					pauseMu.Unlock()
					fmt.Println("Scanning paused.")
				} else {
					paused = false
					pauseMu.Unlock()
					fmt.Println("Scanning resumed.")
				}
			} else if cmd == "-" {
				fmt.Print("Enter IP to remove: ")
				ipToRemove, err := inputReader.ReadString('\n')
				if err != nil {
					if !errors.Is(err, io.EOF) && ctx.Err() == nil {
						log.Printf("Error reading IP: %v", err)
					}
					return
				}
				ipToRemove = strings.TrimSpace(ipToRemove)
				if canceled := cancelActiveScans(ipToRemove); canceled > 0 {
					fmt.Printf("Removed IP %s from scanning.\n", ipToRemove)
				} else {
					fmt.Printf("IP %s not found among active scans.\n", ipToRemove)
				}
			}
		}
	}()
}

func splitCSV(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func main() {
	invokedAsUI := strings.HasPrefix(filepath.Base(os.Args[0]), "kitsuneui")
	ipListPath := flag.String("ips", "ips.txt", "Path to IP list file")
	includeTypes := flag.String("include", "", "Comma-separated file extensions to include (FTP/SMB/rsync)")
	excludeTypes := flag.String("exclude", "", "Comma-separated file extensions to exclude (FTP/SMB/rsync)")
	maxDepth := flag.Int("depth", 3, "Maximum directory depth (FTP/SMB/rsync)")
	servicesFlag := flag.String("services", "ftp", fmt.Sprintf("Comma-separated services or 'all'; optional custom port as name:port. Available: %s", allServiceNames()))
	liveScan := flag.Bool("livescan", false, "Continuously discover open services with a global masscan IPv4 scan and keep ips.txt stocked with 10,000 entries")
	masscanRate := flag.Int("rate", 100000, "masscan packet rate (packets/second) for -livescan")
	dbPath := flag.String("db", "scanned.db", "Scanned-endpoint ledger file preventing re-enumeration (empty string disables); also read by -ui")
	uiMode := flag.Bool("ui", invokedAsUI, "Launch the Kitsune Share Browser web UI (also default when the binary is named kitsuneui)")
	uiAddr := flag.String("ui-addr", "127.0.0.1:8080", "Listen address for -ui")
	uiDest := flag.String("ui-dest", "kitsune-downloads", "Local directory where -ui writes copied files/docs")
	uiResults := flag.String("ui-results", "results.txt", "results.txt scanned by -ui for discovered sources")
	flag.Parse()

	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *uiMode {
		if err := runUI(rootCtx, *uiAddr, *uiResults, *dbPath, *uiDest); err != nil {
			log.Fatalf("kitsuneui: %v", err)
		}
		return
	}

	sel, err := parseServiceSelection(*servicesFlag)
	if err != nil {
		log.Fatalf("Invalid -services: %v", err)
	}

	cfg := scanConfig{
		includes: splitCSV(*includeTypes),
		excludes: splitCSV(*excludeTypes),
		maxDepth: *maxDepth,
		ipFile:   *ipListPath,
	}

	db, err := openScanDB(*dbPath)
	if err != nil {
		log.Fatalf("Error opening scan database: %v", err)
	}
	defer db.Close()

	initResultsFile()
	defer func() {
		fileMu.Lock()
		resultsFile.Close()
		fileMu.Unlock()
	}()

	resultCh := make(chan ScanResult, 100)
	printerDone := make(chan struct{})
	go func() {
		defer close(printerDone)
		for res := range resultCh {
			fmt.Printf("[%s] %s\n", res.IP, res.FilePath)
		}
	}()

	startInputHandler(rootCtx)

	if *liveScan {
		if *masscanRate <= 0 {
			log.Fatalf("Invalid -rate %d: must be greater than zero", *masscanRate)
		}
		err := runLive(rootCtx, cfg, db, *masscanRate, sel, resultCh)
		if rootCtx.Err() != nil {
			fmt.Println("\nScanning stopped.")
			return
		}
		close(resultCh)
		<-printerDone
		if err != nil {
			log.Fatalf("livescan: %v", err)
		}
		fmt.Println("Scanning completed.")
		return
	}

	err = runStatic(rootCtx, cfg, db, sel, resultCh)
	if rootCtx.Err() != nil {
		fmt.Println("\nScanning stopped.")
		return
	}
	close(resultCh)
	<-printerDone
	if err != nil {
		log.Fatalf("Error: %v", err)
	}
	fmt.Println("Scanning completed.")
}
