package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// NFSv3 browser: MOUNT root fh + LOOKUP / GETATTR / READDIRPLUS / READ
// ---------------------------------------------------------------------------

func (w *xdrWriter) opaque(b []byte) {
	w.u32(uint32(len(b)))
	w.b = append(w.b, b...)
	for len(w.b)%4 != 0 {
		w.b = append(w.b, 0)
	}
}

func (w *xdrWriter) u64(v uint64) {
	w.u32(uint32(v >> 32))
	w.u32(uint32(v))
}

func (r *xdrReader) u64() uint64 {
	hi := uint64(r.u32())
	lo := uint64(r.u32())
	return hi<<32 | lo
}

func (r *xdrReader) opaque(max int) []byte {
	if r.err != nil {
		return nil
	}
	n := int(r.u32())
	if r.err != nil || n < 0 || n > max || r.pos+n > len(r.b) {
		r.err = errors.New("short XDR opaque")
		return nil
	}
	out := append([]byte(nil), r.b[r.pos:r.pos+n]...)
	padded := (n + 3) &^ 3
	if r.pos+padded > len(r.b) {
		r.err = errors.New("short XDR opaque padding")
		return nil
	}
	r.pos += padded
	return out
}

func (r *xdrReader) bytes(n int) []byte {
	if r.err != nil || n < 0 || r.pos+n > len(r.b) {
		r.err = errors.New("short XDR bytes")
		return nil
	}
	out := append([]byte(nil), r.b[r.pos:r.pos+n]...)
	r.pos += n
	return out
}

func (r *xdrReader) skip(n int) {
	if r.err != nil || n < 0 || r.pos+n > len(r.b) {
		r.err = errors.New("short XDR skip")
		return
	}
	r.pos += n
}

type nfsFattr struct {
	Type  uint32
	Size  int64
	MTime time.Time
}

// fattr3 is 96 fixed XDR bytes: type,mode,nlink,uid,gid,size,used,rdev,fsid,
// fileid, then atime/mtime/ctime each as (seconds u64, nsecs u32).
func parseFattr3(r *xdrReader) (nfsFattr, error) {
	start := r.pos
	typ := r.u32()
	r.skip(16) // mode,nlink,uid,gid
	sizeHi := uint64(r.u32())
	sizeLo := uint64(r.u32())
	_ = sizeHi
	size := int64(sizeHi<<32 | sizeLo)
	r.skip(32) // used,rdev,fsid,fileid
	r.skip(12) // atime sec+nsec
	msecHi := uint64(r.u32())
	msecLo := uint64(r.u32())
	mnsec := r.u32()
	_ = mnsec
	r.skip(12) // ctime
	if r.err != nil {
		return nfsFattr{}, r.err
	}
	if r.pos-start != 96 {
		return nfsFattr{}, fmt.Errorf("internal fattr3 size %d", r.pos-start)
	}
	sec := int64(msecHi<<32 | msecLo)
	return nfsFattr{Type: typ, Size: size, MTime: time.Unix(sec, 0)}, nil
}

type nfsRPCConn struct {
	conn *boundedConn
}

func dialNFSRPC(ctx context.Context, addr string) (*nfsRPCConn, error) {
	c, err := dialBounded(ctx, addr)
	if err != nil {
		return nil, err
	}
	return &nfsRPCConn{conn: c}, nil
}

func (c *nfsRPCConn) close() {
	if c != nil && c.conn != nil {
		c.conn.Close()
	}
}

func (c *nfsRPCConn) call(timeout time.Duration, prog, vers, proc uint32, args []byte) ([]byte, error) {
	c.conn.SetDeadline(time.Now().Add(timeout))
	xid := uint32(time.Now().UnixNano())
	payload := rpcCallPayloadCred(xid, prog, vers, proc, 1, rpcAuthSys(0, 0), args)
	record := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(record[:4], 0x80000000|uint32(len(payload)))
	copy(record[4:], payload)
	if _, err := c.conn.Write(record); err != nil {
		return nil, err
	}
	var msg []byte
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
			return nil, err
		}
		w := binary.BigEndian.Uint32(hdr[:])
		n := int(w & 0x7fffffff)
		if n > 8*1024*1024 {
			return nil, errors.New("RPC record too large")
		}
		chunk := make([]byte, n)
		if _, err := io.ReadFull(c.conn, chunk); err != nil {
			return nil, err
		}
		msg = append(msg, chunk...)
		if w&0x80000000 != 0 {
			break
		}
	}
	return rpcParseReply(msg, xid)
}

type nfsUI struct {
	src       *uiSource
	mountAddr string
	nfsAddr   string
	exports   []nfsExport
	rootFH    map[string][]byte
	fhCache   map[string][]byte
	conn      *nfsRPCConn
}

func newNFSUI(ctx context.Context, src *uiSource) (*nfsUI, error) {
	mountPort := rpcPortmapGetPort(ctx, src.Host, rpcProgMount, 3)
	if mountPort == 0 {
		return nil, errors.New("NFSv3 mountd not found via rpcbind/111 (NFSv4-only or filtered server; export browsing needs v3)")
	}
	exports, err := rpcNFSExports(ctx, src.Host, mountPort)
	if err != nil {
		return nil, fmt.Errorf("NFS exports: %w", err)
	}
	nfsPort := rpcPortmapGetPort(ctx, src.Host, rpcProgNFS, 3)
	if nfsPort == 0 {
		nfsPort = uint32(src.Port)
	}
	return &nfsUI{
		src:       src,
		mountAddr: net.JoinHostPort(src.Host, fmt.Sprintf("%d", mountPort)),
		nfsAddr:   net.JoinHostPort(src.Host, fmt.Sprintf("%d", nfsPort)),
		exports:   exports,
		rootFH:    map[string][]byte{},
		fhCache:   map[string][]byte{},
	}, nil
}

func (n *nfsUI) Close() error {
	n.conn.close()
	n.conn = nil
	return nil
}

func (n *nfsUI) Shares(ctx context.Context) ([]uiShare, error) {
	out := make([]uiShare, 0, len(n.exports))
	for _, e := range n.exports {
		detail := ""
		if len(e.Groups) > 0 {
			detail = "to: " + strings.Join(e.Groups, ",")
		}
		out = append(out, uiShare{ID: e.Path, Name: e.Path, Kind: "export", Detail: detail})
	}
	return out, nil
}

func (n *nfsUI) nfsCall(ctx context.Context, proc uint32, args []byte) ([]byte, error) {
	if n.conn == nil {
		c, err := dialNFSRPC(ctx, n.nfsAddr)
		if err != nil {
			return nil, err
		}
		n.conn = c
	}
	res, err := n.conn.call(20*time.Second, rpcProgNFS, 3, proc, args)
	if err != nil {
		n.conn.close()
		n.conn = nil
	}
	return res, err
}

func (n *nfsUI) mountRoot(ctx context.Context, export string) ([]byte, error) {
	if fh, ok := n.rootFH[export]; ok {
		return fh, nil
	}
	mc, err := dialNFSRPC(ctx, n.mountAddr)
	if err != nil {
		return nil, err
	}
	defer mc.close()
	w := xdrWriter{}
	w.str(export)
	res, err := mc.call(10*time.Second, rpcProgMount, 3, 1, w.b)
	if err != nil {
		return nil, err
	}
	r := &xdrReader{b: res}
	status := r.u32()
	if status != 0 {
		return nil, fmt.Errorf("NFS MNT %s status %d", export, status)
	}
	fh := r.opaque(1024)
	if r.err != nil || len(fh) == 0 {
		return nil, errors.New("NFS MNT returned no filehandle")
	}
	n.rootFH[export] = fh
	return fh, nil
}

func (n *nfsUI) resolve(ctx context.Context, export, rel string) ([]byte, error) {
	rel = cleanRel(rel)
	key := export + "\x00" + rel
	if fh, ok := n.fhCache[key]; ok {
		return fh, nil
	}
	fh, err := n.mountRoot(ctx, export)
	if err != nil {
		return nil, err
	}
	for _, seg := range splitRel(rel) {
		w := xdrWriter{}
		w.opaque(fh)
		w.str(seg)
		res, err := n.nfsCall(ctx, 3, w.b) // NFSPROC3_LOOKUP
		if err != nil {
			return nil, err
		}
		r := &xdrReader{b: res}
		status := r.u32()
		if status != 0 {
			return nil, fmt.Errorf("NFS LOOKUP %s: status %d", seg, status)
		}
		fh = r.opaque(1024)
		if r.err != nil || len(fh) == 0 {
			return nil, errors.New("NFS LOOKUP returned no filehandle")
		}
	}
	n.fhCache[key] = fh
	return fh, nil
}

func (n *nfsUI) getattr(ctx context.Context, fh []byte) (nfsFattr, error) {
	w := xdrWriter{}
	w.opaque(fh)
	res, err := n.nfsCall(ctx, 1, w.b) // NFSPROC3_GETATTR
	if err != nil {
		return nfsFattr{}, err
	}
	r := &xdrReader{b: res}
	if status := r.u32(); status != 0 {
		return nfsFattr{}, fmt.Errorf("NFS GETATTR status %d", status)
	}
	return parseFattr3(r)
}

func nfsTypeString(t uint32) string {
	switch t {
	case 2:
		return "dir"
	case 4:
		return "chr"
	case 5:
		return "lnk"
	case 6:
		return "sock"
	case 7:
		return "fifo"
	default:
		return "file"
	}
}

func (n *nfsUI) List(ctx context.Context, share, rel string, offset, limit int) (uiListResult, error) {
	rel = cleanRel(rel)
	dirFH, err := n.resolve(ctx, share, rel)
	if err != nil {
		return uiListResult{}, err
	}
	entries, err := n.readDirPlus(ctx, share, rel, dirFH)
	if err != nil {
		// Fallback to plain READDIR + GETATTR when READDIRPLUS is unsupported.
		entries, err = n.readDirPlain(ctx, share, rel, dirFH)
		if err != nil {
			return uiListResult{}, err
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if (entries[i].Type == "dir") != (entries[j].Type == "dir") {
			return entries[i].Type == "dir"
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return uiListResult{Entries: entries, Total: len(entries), Next: -1}, nil
}

func (n *nfsUI) readDirPlus(ctx context.Context, share, rel string, dirFH []byte) ([]uiEntry, error) {
	var out []uiEntry
	cookie := uint64(0)
	verf := make([]byte, 8)
	for page := 0; page < 10000; page++ {
		w := xdrWriter{}
		w.opaque(dirFH)
		w.u64(cookie)
		w.b = append(w.b, verf...)
		w.u32(32768)                        // dircount hint
		w.u32(65536)                        // maxcount
		res, err := n.nfsCall(ctx, 17, w.b) // NFSPROC3_READDIRPLUS
		if err != nil {
			return nil, err
		}
		r := &xdrReader{b: res}
		if status := r.u32(); status != 0 {
			return nil, fmt.Errorf("NFS READDIRPLUS status %d", status)
		}
		verf = r.bytes(8)
		gotAny := false
		for {
			more := r.u32()
			if r.err != nil || more == 0 {
				break
			}
			_ = r.u64() // fileid
			name := r.str()
			entryCookie := r.u64()
			attrFollow := r.u32()
			ft := nfsFattr{Type: 1}
			if attrFollow != 0 {
				f, err := parseFattr3(r)
				if err != nil {
					return nil, err
				}
				ft = f
			}
			fhFollow := r.u32()
			if fhFollow != 0 {
				_ = r.opaque(1024)
			}
			if r.err != nil {
				return nil, r.err
			}
			if name == "" || name == "." || name == ".." {
				continue
			}
			typ := "file"
			if ft.Type == 2 {
				typ = "dir"
			}
			mod := ""
			if !ft.MTime.IsZero() && ft.Type != 2 {
				mod = ft.MTime.Format(time.RFC3339)
			}
			out = append(out, uiEntry{Name: name, Path: joinRel(rel, name), Type: typ, Size: ft.Size, ModTime: mod})
			gotAny = true
			if entryCookie > cookie {
				cookie = entryCookie
			}
		}
		eof := r.u32()
		if r.err != nil {
			return nil, r.err
		}
		if eof != 0 || !gotAny {
			return out, nil
		}
	}
	return out, nil
}

func (n *nfsUI) readDirPlain(ctx context.Context, share, rel string, dirFH []byte) ([]uiEntry, error) {
	var out []uiEntry
	cookie := uint64(0)
	verf := make([]byte, 8)
	for page := 0; page < 10000; page++ {
		w := xdrWriter{}
		w.opaque(dirFH)
		w.u64(cookie)
		w.b = append(w.b, verf...)
		w.u32(65536)
		res, err := n.nfsCall(ctx, 16, w.b) // NFSPROC3_READDIR
		if err != nil {
			return nil, err
		}
		r := &xdrReader{b: res}
		if status := r.u32(); status != 0 {
			return nil, fmt.Errorf("NFS READDIR status %d", status)
		}
		verf = r.bytes(8)
		gotAny := false
		for {
			more := r.u32()
			if r.err != nil || more == 0 {
				break
			}
			_ = r.u64() // fileid
			name := r.str()
			entryCookie := r.u64()
			if r.err != nil {
				return nil, r.err
			}
			if name == "" || name == "." || name == ".." {
				if entryCookie > cookie {
					cookie = entryCookie
				}
				continue
			}
			childRel := joinRel(rel, name)
			entry := uiEntry{Name: name, Path: childRel, Type: "file"}
			if childFH, err := n.resolve(ctx, share, childRel); err == nil {
				if ft, err := n.getattr(ctx, childFH); err == nil {
					entry.Size = ft.Size
					if ft.Type == 2 {
						entry.Type = "dir"
						entry.Size = 0
					} else if !ft.MTime.IsZero() {
						entry.ModTime = ft.MTime.Format(time.RFC3339)
					}
				}
			}
			out = append(out, entry)
			gotAny = true
			if entryCookie > cookie {
				cookie = entryCookie
			}
		}
		eof := r.u32()
		if r.err != nil {
			return nil, r.err
		}
		if eof != 0 || !gotAny {
			return out, nil
		}
	}
	return out, nil
}

type nfsFileReader struct {
	n      *nfsUI
	ctx    context.Context
	fh     []byte
	size   int64
	offset int64
	buf    []byte
	eof    bool
}

func (r *nfsFileReader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		if r.eof || r.offset >= r.size {
			return 0, io.EOF
		}
		count := uint32(65536)
		if rem := r.size - r.offset; rem < int64(count) {
			count = uint32(rem)
		}
		w := xdrWriter{}
		w.opaque(r.fh)
		w.u64(uint64(r.offset))
		w.u32(count)
		base := r.ctx
		if base == nil {
			base = context.Background()
		}
		ctx, cancel := context.WithTimeout(base, 30*time.Second)
		res, err := r.n.nfsCall(ctx, 6, w.b) // NFSPROC3_READ
		cancel()
		if err != nil {
			return 0, err
		}
		rd := &xdrReader{b: res}
		if status := rd.u32(); status != 0 {
			return 0, fmt.Errorf("NFS READ status %d", status)
		}
		_ = rd.u32() // count
		eof := rd.u32()
		data := rd.opaque(4 * 1024 * 1024)
		if rd.err != nil {
			return 0, rd.err
		}
		if len(data) == 0 {
			if eof != 0 {
				r.eof = true
				return 0, io.EOF
			}
			return 0, io.ErrUnexpectedEOF
		}
		r.buf = data
		r.offset += int64(len(data))
		if eof != 0 {
			r.eof = true
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *nfsFileReader) Close() error { return nil }

func (n *nfsUI) Open(ctx context.Context, share, rel string) (uiContent, error) {
	rel = cleanRel(rel)
	fh, err := n.resolve(ctx, share, rel)
	if err != nil {
		return uiContent{}, err
	}
	ft, err := n.getattr(ctx, fh)
	if err != nil {
		return uiContent{}, err
	}
	name := path.Base(rel)
	return uiContent{
		Reader:      &nfsFileReader{n: n, ctx: ctx, fh: fh, size: ft.Size},
		Size:        ft.Size,
		ModTime:     ft.MTime,
		Name:        name,
		ContentType: uiMimeFor(name),
	}, nil
}
