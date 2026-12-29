package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	smb2 "github.com/hirochachacha/go-smb2"
	"github.com/jlaffaye/ftp"
)

// ---------------------------------------------------------------------------
// FTP
// ---------------------------------------------------------------------------

type ftpUI struct {
	src  *uiSource
	conn *ftp.ServerConn
}

func newFTPUI(ctx context.Context, src *uiSource) (*ftpUI, error) {
	user, pass := src.User, src.Pass
	if user == "" {
		user = "anonymous"
		if pass == "" {
			pass = "anonymous"
		}
	}
	conn, err := ftp.Dial(src.Addr(), ftp.DialWithContext(ctx), ftp.DialWithTimeout(6*time.Second))
	if err != nil {
		return nil, err
	}
	if err := conn.Login(user, pass); err != nil {
		conn.Quit()
		return nil, fmt.Errorf("ftp login: %w", err)
	}
	return &ftpUI{src: src, conn: conn}, nil
}

func (f *ftpUI) Close() error {
	if f.conn != nil {
		return f.conn.Quit()
	}
	return nil
}

func (f *ftpUI) Shares(ctx context.Context) ([]uiShare, error) {
	return []uiShare{{ID: "root", Name: "/", Kind: "files", Detail: "FTP root"}}, nil
}

func (f *ftpUI) List(ctx context.Context, share, rel string, offset, limit int) (uiListResult, error) {
	rel = cleanRel(rel)
	dir := "/"
	if rel != "" {
		dir = "/" + rel
	}
	entries, err := f.conn.List(dir)
	if err != nil {
		return uiListResult{}, err
	}
	out := make([]uiEntry, 0, len(entries))
	for _, e := range entries {
		if e.Name == "" || e.Name == "." || e.Name == ".." {
			continue
		}
		typ := "file"
		if e.Type == ftp.EntryTypeFolder {
			typ = "dir"
		}
		var mod string
		if !e.Time.IsZero() {
			mod = e.Time.Format(time.RFC3339)
		}
		out = append(out, uiEntry{Name: e.Name, Path: joinRel(rel, e.Name), Type: typ, Size: int64(e.Size), ModTime: mod})
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Type == "dir") != (out[j].Type == "dir") {
			return out[i].Type == "dir"
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return uiListResult{Entries: out, Total: len(out), Next: -1}, nil
}

func (f *ftpUI) Open(ctx context.Context, share, rel string) (uiContent, error) {
	rel = cleanRel(rel)
	r, err := f.conn.Retr("/" + rel)
	if err != nil {
		return uiContent{}, err
	}
	name := path.Base(rel)
	return uiContent{Reader: r, Name: name, ContentType: uiMimeFor(name)}, nil
}

// ---------------------------------------------------------------------------
// SMB (SMB2/3 via go-smb2; guest/anonymous unless credentials supplied)
// ---------------------------------------------------------------------------

type smbUI struct {
	src    *uiSource
	sess   *smb2.Session
	conn   *boundedConn
	mounts map[string]*smb2.Share
}

func newSMBUI(ctx context.Context, src *uiSource) (*smbUI, error) {
	creds := [][2]string{{"guest", ""}, {"anonymous", ""}, {"guest", "guest"}}
	if src.User != "" {
		creds = [][2]string{{src.User, src.Pass}}
	}
	var sess *smb2.Session
	var conn *boundedConn
	var lastErr error
	for _, c := range creds {
		s, cn, err := dialSMBSession(ctx, src.Addr(), c[0], c[1])
		if err == nil {
			sess, conn, lastErr = s, cn, nil
			break
		}
		lastErr = err
		var malformed *smbMalformedError
		if errors.As(err, &malformed) {
			return nil, err
		}
	}
	if sess == nil {
		if lastErr == nil {
			lastErr = errors.New("SMB authentication failed")
		}
		return nil, lastErr
	}
	return &smbUI{src: src, sess: sess, conn: conn, mounts: map[string]*smb2.Share{}}, nil
}

func (s *smbUI) Close() error {
	if s.sess != nil {
		for _, sh := range s.mounts {
			_ = sh.Umount()
		}
		_ = s.sess.Logoff()
	}
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

func (s *smbUI) Shares(ctx context.Context) (names []uiShare, err error) {
	// Recover library panics on weird servers and turn them into an API error.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("malformed SMB reply: %v", r)
		}
	}()
	s.conn.SetDeadline(time.Now().Add(15 * time.Second))
	raw, err := s.sess.WithContext(ctx).ListSharenames()
	if err != nil {
		return nil, err
	}
	sort.Strings(raw)
	out := make([]uiShare, 0, len(raw))
	for _, name := range raw {
		if name == "" || strings.EqualFold(name, "IPC$") {
			continue
		}
		out = append(out, uiShare{ID: name, Name: name, Kind: "share"})
	}
	return out, nil
}

func (s *smbUI) mount(share string) (*smb2.Share, error) {
	if sh, ok := s.mounts[share]; ok {
		return sh, nil
	}
	s.conn.SetDeadline(time.Now().Add(15 * time.Second))
	sh, err := s.sess.Mount(share)
	if err != nil {
		return nil, err
	}
	s.mounts[share] = sh
	return sh, nil
}

func (s *smbUI) List(ctx context.Context, share, rel string, offset, limit int) (out uiListResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("malformed SMB reply: %v", r)
		}
	}()
	rel = cleanRel(rel)
	sh, err := s.mount(share)
	if err != nil {
		return uiListResult{}, err
	}
	internal := strings.ReplaceAll(rel, "/", `\`)
	s.conn.SetDeadline(time.Now().Add(20 * time.Second))
	infos, err := sh.ReadDir(internal)
	if err != nil {
		return uiListResult{}, err
	}
	entries := make([]uiEntry, 0, len(infos))
	for _, info := range infos {
		name := info.Name()
		if name == "" || name == "." || name == ".." {
			continue
		}
		typ := "file"
		if info.IsDir() {
			typ = "dir"
		}
		entries = append(entries, uiEntry{
			Name: name, Path: joinRel(rel, name), Type: typ,
			Size: info.Size(), ModTime: info.ModTime().Format(time.RFC3339),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if (entries[i].Type == "dir") != (entries[j].Type == "dir") {
			return entries[i].Type == "dir"
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return uiListResult{Entries: entries, Total: len(entries), Next: -1}, nil
}

func (s *smbUI) Open(ctx context.Context, share, rel string) (content uiContent, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("malformed SMB reply: %v", r)
		}
	}()
	rel = cleanRel(rel)
	sh, err := s.mount(share)
	if err != nil {
		return uiContent{}, err
	}
	internal := strings.ReplaceAll(rel, "/", `\`)
	s.conn.SetDeadline(time.Now().Add(60 * time.Second))
	f, err := sh.Open(internal)
	if err != nil {
		return uiContent{}, err
	}
	name := path.Base(rel)
	info, statErr := f.Stat()
	c := uiContent{Reader: f, Name: name, ContentType: uiMimeFor(name)}
	if statErr == nil {
		c.Size = info.Size()
		c.ModTime = info.ModTime()
	}
	return c, nil
}

// ---------------------------------------------------------------------------
// rsync daemon (module list via native protocol, listing/transfer via local
// rsync client, invoked non-interactively)
// ---------------------------------------------------------------------------

type rsyncUI struct{ src *uiSource }

func (r *rsyncUI) Close() error { return nil }

type rsyncModuleInfo struct {
	Name    string
	Comment string
}

func rsyncModulesRaw(ctx context.Context, addr string) ([]rsyncModuleInfo, error) {
	conn, err := dialBounded(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, "@RSYNCD: 31.0\n"); err != nil {
		return nil, err
	}
	rd := bufio.NewReaderSize(conn, 64*1024)
	greeting, err := rd.ReadString('\n')
	if err != nil || !strings.HasPrefix(greeting, "@RSYNCD:") {
		return nil, errors.New("not an rsync daemon")
	}
	if _, err := io.WriteString(conn, "#list\n"); err != nil {
		return nil, err
	}
	var mods []rsyncModuleInfo
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "@RSYNCD: EXIT") || strings.HasPrefix(line, "@ERROR") {
			break
		}
		if line == "" || strings.HasPrefix(line, "@RSYNCD:") {
			continue
		}
		name, comment := line, ""
		if idx := strings.IndexByte(line, '\t'); idx >= 0 {
			name = strings.TrimSpace(line[:idx])
			comment = strings.TrimSpace(line[idx+1:])
		} else if fields := strings.Fields(line); len(fields) >= 2 {
			name = fields[0]
			comment = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), fields[0]))
		}
		if name == "" || strings.HasPrefix(name, "@") {
			continue
		}
		mods = append(mods, rsyncModuleInfo{Name: name, Comment: comment})
	}
	return mods, nil
}

func (r *rsyncUI) rsyncURL(share, rel string, dir bool) string {
	var b strings.Builder
	b.WriteString("rsync://")
	b.WriteString(r.src.Addr())
	b.WriteByte('/')
	b.WriteString(url.PathEscape(share))
	rel = cleanRel(rel)
	if rel != "" {
		b.WriteByte('/')
		for i, seg := range strings.Split(rel, "/") {
			if i > 0 {
				b.WriteByte('/')
			}
			b.WriteString(url.PathEscape(seg))
		}
	}
	if dir {
		b.WriteByte('/')
	}
	return b.String()
}

func (r *rsyncUI) run(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "rsync", args...)
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 2 * time.Second
	env := append(os.Environ(), "TERM=dumb")
	if r.src.Pass != "" {
		env = append(env, "RSYNC_PASSWORD="+r.src.Pass)
	} else {
		env = append(env, "RSYNC_PASSWORD=")
	}
	cmd.Env = env
	return cmd
}

func (r *rsyncUI) authArgs() []string {
	if r.src.Pass != "" {
		return nil
	}
	return []string{"--password-file=/dev/null"}
}

func (r *rsyncUI) Shares(ctx context.Context) ([]uiShare, error) {
	mods, err := rsyncModulesRaw(ctx, r.src.Addr())
	if err != nil {
		return nil, err
	}
	out := make([]uiShare, 0, len(mods))
	for _, m := range mods {
		out = append(out, uiShare{ID: m.Name, Name: m.Name, Kind: "module", Detail: m.Comment})
	}
	if len(out) == 0 {
		return nil, errors.New("rsync daemon returned no modules")
	}
	return out, nil
}

func parseRsyncSize(s string) int64 {
	s = strings.ReplaceAll(s, ",", "")
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func (r *rsyncUI) List(ctx context.Context, share, rel string, offset, limit int) (uiListResult, error) {
	rsyncPath, err := exec.LookPath("rsync")
	if err != nil {
		return uiListResult{}, errors.New("local rsync client is required for rsync browsing")
	}
	rel = cleanRel(rel)
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	args := []string{"--list-only", "--no-motd", "--contimeout=5", "--timeout=15"}
	args = append(args, r.authArgs()...)
	args = append(args, r.rsyncURL(share, rel, true))
	cmd := r.run(cctx, args...)
	cmd.Path = rsyncPath
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	outBytes, err := cmd.Output()
	if err != nil {
		return uiListResult{}, fmt.Errorf("rsync list: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	var entries []uiEntry
	for _, line := range strings.Split(string(outBytes), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		mode := fields[0]
		if mode == "" {
			continue
		}
		nameAndLink := rsyncPathWithSpaces(line, fields, 4)
		if idx := strings.Index(nameAndLink, " -> "); idx >= 0 {
			nameAndLink = nameAndLink[:idx]
		}
		nameAndLink = strings.TrimPrefix(nameAndLink, "./")
		nameAndLink = strings.TrimRight(nameAndLink, "/")
		if nameAndLink == "" || nameAndLink == "." || nameAndLink == ".." {
			continue
		}
		name := nameAndLink
		// Some servers prefix the module path; listings are relative to the URL.
		if strings.Contains(name, "/") && rel == "" {
			name = path.Base(name)
		}
		typ := "file"
		if mode[0] == 'd' {
			typ = "dir"
		}
		size := parseRsyncSize(fields[1])
		if typ == "dir" {
			size = 0
		}
		mod := ""
		if len(fields) >= 4 {
			if t, err := time.Parse("2006/01/02 15:04:05", fields[2]+" "+fields[3]); err == nil {
				mod = t.Format(time.RFC3339)
			}
		}
		entries = append(entries, uiEntry{Name: name, Path: joinRel(rel, name), Type: typ, Size: size, ModTime: mod})
	}
	sort.Slice(entries, func(i, j int) bool {
		if (entries[i].Type == "dir") != (entries[j].Type == "dir") {
			return entries[i].Type == "dir"
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return uiListResult{Entries: entries, Total: len(entries), Next: -1}, nil
}

type tempFileContent struct {
	*os.File
	path string
}

func (t *tempFileContent) Close() error {
	err := t.File.Close()
	_ = os.Remove(t.path)
	return err
}

func (r *rsyncUI) Open(ctx context.Context, share, rel string) (uiContent, error) {
	rel = cleanRel(rel)
	tmp, err := os.CreateTemp("", "kitsune-rsync-*")
	if err != nil {
		return uiContent{}, err
	}
	tmpPath := tmp.Name()
	tmp.Close()
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	args := []string{"--no-motd", "--times", "--contimeout=5", "--timeout=120"}
	args = append(args, r.authArgs()...)
	args = append(args, r.rsyncURL(share, rel, false), tmpPath)
	cmd := r.run(cctx, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_ = os.Remove(tmpPath)
		return uiContent{}, fmt.Errorf("rsync download: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	f, err := os.Open(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return uiContent{}, err
	}
	info, _ := f.Stat()
	name := path.Base(rel)
	c := uiContent{Reader: &tempFileContent{File: f, path: tmpPath}, Name: name, ContentType: uiMimeFor(name)}
	if info != nil {
		c.Size = info.Size()
		c.ModTime = info.ModTime()
	}
	return c, nil
}

func (r *rsyncUI) CopyTo(ctx context.Context, share, rel, dest string) error {
	if err := os.MkdirAll(filepathDir(dest), 0755); err != nil {
		return err
	}
	part := dest + ".part"
	_ = os.Remove(part)
	args := []string{"--no-motd", "--times", "--contimeout=5", "--timeout=300"}
	args = append(args, r.authArgs()...)
	args = append(args, r.rsyncURL(share, cleanRel(rel), false), part)
	cmd := r.run(ctx, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_ = os.Remove(part)
		return fmt.Errorf("rsync copy: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return os.Rename(part, dest)
}

func filepathDir(p string) string {
	i := strings.LastIndexAny(p, `/\`)
	if i < 0 {
		return "."
	}
	if i == 0 {
		return p[:1]
	}
	return p[:i]
}
