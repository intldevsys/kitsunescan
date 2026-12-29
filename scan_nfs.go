package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Tiny ONC-RPC / XDR client (enough for portmap GETPORT + MOUNT EXPORT)
// ---------------------------------------------------------------------------

type xdrWriter struct{ b []byte }

func (w *xdrWriter) u32(v uint32) {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], v)
	w.b = append(w.b, tmp[:]...)
}

func (w *xdrWriter) str(s string) {
	w.u32(uint32(len(s)))
	w.b = append(w.b, s...)
	for len(w.b)%4 != 0 {
		w.b = append(w.b, 0)
	}
}

type xdrReader struct {
	b   []byte
	pos int
	err error
}

func (r *xdrReader) remaining() int {
	if r.pos >= len(r.b) {
		return 0
	}
	return len(r.b) - r.pos
}

func (r *xdrReader) u32() uint32 {
	if r.err != nil || r.pos+4 > len(r.b) {
		r.err = errors.New("short XDR u32")
		return 0
	}
	v := binary.BigEndian.Uint32(r.b[r.pos : r.pos+4])
	r.pos += 4
	return v
}

func (r *xdrReader) str() string {
	if r.err != nil {
		return ""
	}
	n := int(r.u32())
	if r.err != nil || n < 0 || r.pos+n > len(r.b) {
		r.err = errors.New("short XDR string")
		return ""
	}
	s := string(r.b[r.pos : r.pos+n])
	padded := (n + 3) &^ 3
	if r.pos+padded > len(r.b) {
		r.err = errors.New("short XDR padding")
		return ""
	}
	r.pos += padded
	return s
}

const (
	rpcProgPortmap = 100000
	rpcProgNFS     = 100003
	rpcProgMount   = 100005
)

// rpcbindPort is a variable so tests can point at a mock rpcbind.
var rpcbindPort = 111

func rpcCallPayloadCred(xid, prog, vers, proc, credFlavor uint32, credBody, args []byte) []byte {
	w := xdrWriter{}
	w.u32(xid)
	w.u32(0) // CALL
	w.u32(2) // RPC version
	w.u32(prog)
	w.u32(vers)
	w.u32(proc)
	w.u32(credFlavor)
	w.u32(uint32(len(credBody)))
	w.b = append(w.b, credBody...)
	for len(w.b)%4 != 0 {
		w.b = append(w.b, 0)
	}
	w.u32(0) // verf AUTH_NULL
	w.u32(0)
	w.b = append(w.b, args...)
	return w.b
}

func rpcCallPayload(xid, prog, vers, proc uint32, args []byte) []byte {
	return rpcCallPayloadCred(xid, prog, vers, proc, 0, nil, args)
}

// rpcAuthSys builds an AUTH_SYS credential body (uid/gid, no aux groups).
func rpcAuthSys(uid, gid uint32) []byte {
	w := xdrWriter{}
	w.u32(0)  // stamp
	w.str("") // machine name
	w.u32(uid)
	w.u32(gid)
	w.u32(0) // auxiliary gids count
	return w.b
}

func rpcParseReply(msg []byte, xid uint32) ([]byte, error) {
	r := &xdrReader{b: msg}
	if r.u32() != xid {
		return nil, errors.New("RPC xid mismatch")
	}
	if r.u32() != 1 {
		return nil, errors.New("RPC reply is not a REPLY")
	}
	replyStat := r.u32()
	if r.err != nil {
		return nil, r.err
	}
	if replyStat != 0 {
		return nil, fmt.Errorf("RPC call denied (reply_stat=%d)", replyStat)
	}
	_ = r.u32()             // verifier flavor
	verfLen := int(r.u32()) // verifier length
	if r.err != nil {
		return nil, r.err
	}
	if verfLen > 0 {
		padded := (verfLen + 3) &^ 3
		if r.pos+padded > len(r.b) {
			return nil, errors.New("short RPC verifier")
		}
		r.pos += padded
	}
	acceptStat := r.u32()
	if r.err != nil {
		return nil, r.err
	}
	if acceptStat != 0 {
		return nil, fmt.Errorf("RPC call failed (accept_stat=%d)", acceptStat)
	}
	return r.b[r.pos:], nil
}

func rpcCallTCP(ctx context.Context, addr string, timeout time.Duration, prog, vers, proc uint32, args []byte) ([]byte, error) {
	conn, err := dialBounded(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	xid := uint32(time.Now().UnixNano())
	payload := rpcCallPayload(xid, prog, vers, proc, args)
	record := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(record[:4], 0x80000000|uint32(len(payload)))
	copy(record[4:], payload)
	if _, err := conn.Write(record); err != nil {
		return nil, err
	}

	var msg []byte
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, err
		}
		w := binary.BigEndian.Uint32(hdr[:])
		last := w&0x80000000 != 0
		n := int(w & 0x7fffffff)
		if n > 8*1024*1024 {
			return nil, errors.New("RPC record too large")
		}
		chunk := make([]byte, n)
		if _, err := io.ReadFull(conn, chunk); err != nil {
			return nil, err
		}
		msg = append(msg, chunk...)
		if last {
			break
		}
	}
	return rpcParseReply(msg, xid)
}

func rpcCallUDP(ctx context.Context, addr string, timeout time.Duration, prog, vers, proc uint32, args []byte) ([]byte, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	xid := uint32(time.Now().UnixNano())
	payload := rpcCallPayload(xid, prog, vers, proc, args)
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	buf := make([]byte, 64*1024)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return rpcParseReply(buf[:n], xid)
}

func rpcPortmapGetPort(ctx context.Context, host string, prog, vers uint32) uint32 {
	w := xdrWriter{}
	w.u32(prog)
	w.u32(vers)
	w.u32(6) // IPPROTO_TCP
	w.u32(0)
	addr := net.JoinHostPort(host, strconv.Itoa(rpcbindPort))
	res, err := rpcCallTCP(ctx, addr, 3*time.Second, rpcProgPortmap, 2, 3, w.b)
	if err != nil {
		res, err = rpcCallUDP(ctx, addr, 3*time.Second, rpcProgPortmap, 2, 3, w.b)
	}
	if err != nil {
		return 0
	}
	r := &xdrReader{b: res}
	port := r.u32()
	if r.err != nil || port > 65535 {
		return 0
	}
	return port
}

type nfsExport struct {
	Path   string
	Groups []string
}

func rpcNFSExports(ctx context.Context, host string, port uint32) ([]nfsExport, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	res, err := rpcCallTCP(ctx, addr, 6*time.Second, rpcProgMount, 3, 5, nil)
	if err != nil {
		return nil, err
	}
	r := &xdrReader{b: res}
	var exports []nfsExport
	for more := r.u32(); more != 0 && r.err == nil; more = r.u32() {
		path := r.str()
		if r.err != nil {
			break
		}
		exp := nfsExport{Path: path}
		for gmore := r.u32(); gmore != 0 && r.err == nil; gmore = r.u32() {
			g := r.str()
			if r.err == nil && g != "" {
				exp.Groups = append(exp.Groups, g)
			}
		}
		exports = append(exports, exp)
	}
	if r.err != nil {
		return exports, r.err
	}
	return exports, nil
}

func rpcNFSProbe(ctx context.Context, addr string, vers uint32) bool {
	_, err := rpcCallTCP(ctx, addr, 4*time.Second, rpcProgNFS, vers, 0, nil)
	return err == nil
}

func scanNFS(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	mountPort := rpcPortmapGetPort(ctx, ep.IP, rpcProgMount, 3)
	if mountPort != 0 {
		exports, err := rpcNFSExports(ctx, ep.IP, mountPort)
		if err == nil {
			if len(exports) == 0 {
				em.Emit(artifactURL(ep, "/ [NFSv3 reachable, no exports returned]"))
				return
			}
			for _, exp := range exports {
				path := sanitizeArtifact(exp.Path)
				if !strings.HasPrefix(path, "/") {
					path = "/" + path
				}
				if len(exp.Groups) > 0 {
					path += " (to: " + strings.Join(exp.Groups, ",") + ")"
				}
				if !em.Emit(artifactURL(ep, path)) {
					return
				}
			}
			return
		}
	}

	// No v3 mountd via rpcbind: at least fingerprint NFSv4/v3 on 2049.
	if rpcNFSProbe(ctx, ep.Addr(), 4) {
		em.Emit(artifactURL(ep, "/ [NFSv4 service; rpcbind/mountd export list unavailable]"))
		return
	}
	if rpcNFSProbe(ctx, ep.Addr(), 3) {
		em.Emit(artifactURL(ep, "/ [NFSv3 service; rpcbind/mountd export list unavailable]"))
	}
}
