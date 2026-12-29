package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// scanRsync lists rsync daemon modules (the anonymous "shares") and, when the
// local rsync client exists, recursively lists files in each module up to the
// usual depth/extension/8,000-result limits.
func scanRsync(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	conn, err := dialBounded(ctx, ep.Addr())
	if err != nil {
		return
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, "@RSYNCD: 31.0\n"); err != nil {
		conn.Close()
		return
	}
	rd := bufio.NewReaderSize(conn, 64*1024)
	greeting, err := rd.ReadString('\n')
	if err != nil || !strings.HasPrefix(greeting, "@RSYNCD:") {
		conn.Close()
		return
	}
	if _, err := io.WriteString(conn, "#list\n"); err != nil {
		conn.Close()
		return
	}

	type rsyncModule struct {
		name    string
		comment string
	}
	var modules []rsyncModule
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "@RSYNCD: EXIT") {
			break
		}
		if strings.HasPrefix(line, "@ERROR") {
			break
		}
		if line == "" || strings.HasPrefix(line, "@RSYNCD:") {
			continue
		}
		name, comment := line, ""
		if idx := strings.IndexAny(line, "\t"); idx >= 0 {
			name = strings.TrimSpace(line[:idx])
			comment = strings.TrimSpace(line[idx+1:])
		} else if fields := strings.Fields(line); len(fields) >= 2 {
			name = fields[0]
			comment = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), fields[0]))
		}
		if name == "" || strings.HasPrefix(name, "@") {
			continue
		}
		modules = append(modules, rsyncModule{name: name, comment: comment})
	}
	conn.Close()

	if len(modules) == 0 {
		em.Emit(artifactURL(ep, "/ [rsync daemon, no public modules]"))
		return
	}
	for _, mod := range modules {
		artifact := artifactURL(ep, "/"+sanitizeArtifact(mod.name))
		if mod.comment != "" {
			artifact += " (" + truncateText(mod.comment, 100) + ")"
		}
		if !em.Emit(artifact) {
			return
		}
	}

	rsyncPath, err := exec.LookPath("rsync")
	if err != nil {
		return
	}
	for _, mod := range modules {
		if ctx.Err() != nil {
			return
		}
		listRsyncModule(ctx, ep, rsyncPath, mod.name, cfg, em)
	}
}

func rsyncDepthOK(rel string, maxDepth int) bool {
	rel = strings.Trim(rel, "/")
	if rel == "" {
		return false
	}
	depth := strings.Count(rel, "/")
	return depth <= maxDepth
}

func rsyncFileAllowed(name string, cfg *scanConfig) bool {
	if len(cfg.includes) > 0 {
		ok := false
		for _, ext := range cfg.includes {
			if strings.HasSuffix(name, ext) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for _, ext := range cfg.excludes {
		if strings.HasSuffix(name, ext) {
			return false
		}
	}
	return true
}

// listRsyncModule runs the rsync client in --list-only mode because the native
// file-list wire protocol is considerably heavier than module listing.
func listRsyncModule(ctx context.Context, ep Endpoint, rsyncPath, module string, cfg *scanConfig, em *emitter) {
	modCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	urlStr := fmt.Sprintf("rsync://%s/%s/", ep.Addr(), url.PathEscape(module))
	// --password-file=/dev/null supplies an empty password instead of prompting;
	// Setsid detaches the controlling tty so getpass can never block on "Password:".
	cmd := exec.CommandContext(modCtx, rsyncPath, "--list-only", "--no-motd", "--recursive", "--contimeout=5", "--timeout=8", "--password-file=/dev/null", urlStr)
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = append(os.Environ(), "RSYNC_PASSWORD=", "TERM=dumb")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		mode := fields[0]
		if len(mode) == 0 || mode[0] == 'd' {
			continue
		}
		// Standard rsync --list-only: perms size YYYY/MM/DD HH:MM:SS path...
		// Recover the path with its spaces from the original line.
		path := rsyncPathWithSpaces(line, fields, 4)
		if path == "" || path == "." || path == "./" {
			continue
		}
		path = strings.TrimPrefix(path, "./")
		path = strings.Trim(path, "/")
		if path == "" || !rsyncDepthOK(path, cfg.maxDepth) {
			continue
		}
		base := path
		if idx := strings.LastIndex(base, "/"); idx >= 0 {
			base = base[idx+1:]
		}
		if !rsyncFileAllowed(base, cfg) {
			continue
		}
		if !em.Emit(artifactURL(ep, "/"+sanitizeArtifact(module)+"/"+sanitizeArtifact(path))) {
			break
		}
	}
	// If we stopped early due to the cap, kill rsync instead of draining it.
	if modCtx.Err() == nil && em.count >= em.limit {
		cancel()
	}
	_ = cmd.Wait()
}

// rsyncPathWithSpaces extracts everything after the timestamp from an rsync
// --list-only line. fields[0]=perms, [1]=size, [2]=date, [3]=time, [4:]=path.
func rsyncPathWithSpaces(line string, fields []string, startField int) string {
	// Find the character offset where the startField-th field begins.
	pos := 0
	for i := 0; i < startField && pos < len(line); i++ {
		// skip whitespace
		for pos < len(line) && (line[pos] == ' ' || line[pos] == '\t') {
			pos++
		}
		// skip field token
		for pos < len(line) && line[pos] != ' ' && line[pos] != '\t' {
			pos++
		}
	}
	for pos < len(line) && (line[pos] == ' ' || line[pos] == '\t') {
		pos++
	}
	if pos >= len(line) {
		return ""
	}
	return strings.TrimRight(line[pos:], "\r\n")
}
