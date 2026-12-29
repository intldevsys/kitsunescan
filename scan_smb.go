package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	smb2 "github.com/hirochachacha/go-smb2"
)

// smbMalformedError marks a host that sent garbage/truncated SMB packets so we
// skip it immediately instead of trying more credentials/fallbacks.
type smbMalformedError struct{ detail string }

func (e *smbMalformedError) Error() string { return "malformed SMB reply: " + e.detail }

func dialSMBSession(ctx context.Context, addr, user, pass string) (sess *smb2.Session, conn *boundedConn, err error) {
	conn, err = dialBounded(ctx, addr)
	if err != nil {
		return nil, nil, err
	}
	// go-smb2 v1.1.0 can slice out of bounds on short/forged error packets
	// (PacketCodec.Data does p[64:] unconditionally). Recover per host so one
	// weird responder can never take down the scan.
	defer func() {
		if r := recover(); r != nil {
			if conn != nil {
				conn.Close()
			}
			sess, conn = nil, nil
			err = &smbMalformedError{detail: fmt.Sprint(r)}
		}
	}()
	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{User: user, Password: pass},
	}
	conn.SetDeadline(time.Now().Add(12 * time.Second))
	sess, err = d.DialContext(ctx, conn)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	return sess, conn, nil
}

type smbShare struct {
	name    string
	comment string
}

// smbSharesExternal is a null-session fallback for hosts where go-smb2's
// guest/anonymous NTLM logon is refused but smbclient -N still lists shares.
func smbSharesExternal(ctx context.Context, ep Endpoint) []smbShare {
	smbclient, err := exec.LookPath("smbclient")
	if err != nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, smbclient, "-g", "-N", "-L", ep.IP, "-p", strconv.Itoa(ep.Port))
	cmd.Stdin = nil // EOF instead of a terminal read
	// Detach from the controlling tty so smbclient/getpass can never print a
	// blocking "Password:" prompt; a password-required host simply fails out.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = append(os.Environ(), "TERM=dumb")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil
	}
	var shares []smbShare
	rd := bufio.NewReader(out)
	for {
		line, err := rd.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimSpace(line)
			// -g output: Type|name|comment
			parts := strings.Split(line, "|")
			if len(parts) >= 2 {
				typ := strings.ToLower(parts[0])
				if typ == "disk" || typ == "ipc" || typ == "printer" {
					name := parts[1]
					if name != "" && !strings.EqualFold(name, "IPC$") {
						comment := ""
						if len(parts) >= 3 {
							comment = parts[2]
						}
						shares = append(shares, smbShare{name: name, comment: comment})
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	_ = cmd.Wait()
	return shares
}

func scanSMB(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	creds := [][2]string{{"guest", ""}, {"anonymous", ""}, {"guest", "guest"}}
	var sess *smb2.Session
	var conn *boundedConn
	for _, c := range creds {
		if ctx.Err() != nil {
			return
		}
		s, cn, err := dialSMBSession(ctx, ep.Addr(), c[0], c[1])
		if err == nil {
			sess, conn = s, cn
			break
		}
		var malformed *smbMalformedError
		if errors.As(err, &malformed) {
			log.Printf("Skipping SMB %s: %v", ep.Addr(), malformed)
			return
		}
	}
	if sess == nil {
		// Still try a null-session share enumeration with smbclient if present.
		shares := smbSharesExternal(ctx, ep)
		if len(shares) == 0 {
			return
		}
		for _, sh := range shares {
			artifact := artifactURL(ep, "/"+sanitizeArtifact(sh.name))
			if sh.comment != "" {
				artifact += " (" + truncateText(sh.comment, 100) + ")"
			}
			if !em.Emit(artifact) {
				return
			}
		}
		return
	}
	defer sess.Logoff()
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))

	csess := sess.WithContext(ctx)
	names, err := csess.ListSharenames()
	if err != nil || len(names) == 0 {
		// Fall back to smbclient null session listing if RPC enumeration failed.
		ext := smbSharesExternal(ctx, ep)
		for _, sh := range ext {
			artifact := artifactURL(ep, "/"+sanitizeArtifact(sh.name))
			if sh.comment != "" {
				artifact += " (" + truncateText(sh.comment, 100) + ")"
			}
			if !em.Emit(artifact) {
				return
			}
		}
		return
	}

	sort.Strings(names)
	for _, name := range names {
		if name == "" || strings.EqualFold(name, "IPC$") {
			continue
		}
		if !em.Emit(artifactURL(ep, "/"+sanitizeArtifact(name))) {
			return
		}
		if em.count >= em.limit {
			return
		}
		conn.SetDeadline(time.Now().Add(15 * time.Second))
		share, err := csess.Mount(name)
		if err != nil {
			continue
		}
		walkSMBShare(ctx, conn, share, ep, name, cfg, em)
		share.Umount()
	}
}

func smbFileAllowed(name string, cfg *scanConfig) bool {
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

func walkSMBShare(ctx context.Context, conn *boundedConn, share *smb2.Share, ep Endpoint, shareName string, cfg *scanConfig, em *emitter) {
	var walk func(dir, display string, depth int) bool
	walk = func(dir, display string, depth int) bool {
		if depth > cfg.maxDepth || ctx.Err() != nil {
			return ctx.Err() == nil
		}
		conn.SetDeadline(time.Now().Add(15 * time.Second))
		infos, err := share.ReadDir(dir)
		if err != nil {
			return true
		}
		sort.Slice(infos, func(i, j int) bool { return infos[i].Name() < infos[j].Name() })
		for _, info := range infos {
			name := info.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			childGo := name
			if dir != "" {
				childGo = dir + `\` + name
			}
			childDisplay := name
			if display != "" {
				childDisplay = display + "/" + name
			}
			if info.IsDir() {
				if !walk(childGo, childDisplay, depth+1) {
					return false
				}
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				// Still report symlinked files, they often point at interesting data.
			}
			if !smbFileAllowed(name, cfg) {
				continue
			}
			artifact := fmt.Sprintf("smb://%s/%s/%s", ep.Addr(), sanitizeArtifact(shareName), sanitizeArtifact(childDisplay))
			if !em.Emit(artifact) {
				return false
			}
		}
		return true
	}
	walk("", "", 0)
}
