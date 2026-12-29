package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestUIRegistryDiscoveryAndManual(t *testing.T) {
	dir := t.TempDir()
	resultsPath := filepath.Join(dir, "results.txt")
	dbPath := filepath.Join(dir, "scanned.db")
	results := strings.Join([]string{
		"[203.0.113.7] /etc/passwd",
		"[203.0.113.8] smb://203.0.113.8:1445/public/file.txt",
		"[203.0.113.9] rsync://203.0.113.9:873/notes/x.txt",
		"[203.0.113.10] elasticsearch://203.0.113.10:9200/logs-2026 (docs=42)",
		"[203.0.113.11] vnc://203.0.113.11:5900/ [RFB no-auth]",
	}, "\n")
	db := strings.Join([]string{
		"203.0.113.20",
		"203.0.113.21:6379",
		"203.0.113.22:2049",
		"203.0.113.23:1445",
		"10.0.0.0/8",
		"# comment",
	}, "\n")
	os.WriteFile(resultsPath, []byte(results), 0644)
	os.WriteFile(dbPath, []byte(db), 0644)

	reg := newUIRegistry(resultsPath, dbPath)
	byID := map[string]uiSource{}
	for _, s := range reg.All() {
		byID[s.ID] = s
	}
	wantResults := []string{"ftp://203.0.113.7:21", "smb://203.0.113.8:1445", "rsync://203.0.113.9:873", "elasticsearch://203.0.113.10:9200"}
	for _, id := range wantResults {
		s, ok := byID[id]
		if !ok || !s.HasResults || !s.Discovered {
			t.Errorf("missing confirmed source %s: %+v ok=%v", id, s, ok)
		}
	}
	if _, ok := byID["vnc://203.0.113.11:5900"]; ok {
		t.Error("non-browseable vnc source should be ignored")
	}
	for _, id := range []string{"ftp://203.0.113.20:21", "redis://203.0.113.21:6379", "nfs://203.0.113.22:2049"} {
		s, ok := byID[id]
		if !ok || s.HasResults || !s.Discovered {
			t.Errorf("missing ledger source %s: %+v ok=%v", id, s, ok)
		}
	}
	if _, ok := byID["smb://203.0.113.23:1445"]; ok {
		t.Error("unknown custom port from ledger should be skipped")
	}

	// Manual target with creds overrides an existing discovered source.
	manual, err := reg.AddManual("mongo", "203.0.113.50", 0, "admin", "secret", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if manual.ID != "mongodb://203.0.113.50:27017" || manual.Port != 27017 {
		t.Fatalf("manual source id/port wrong: %+v", manual)
	}
	got, ok := reg.Get(manual.ID)
	if !ok || got.User != "admin" || got.Pass != "secret" || !got.Manual {
		t.Fatalf("manual source not returned with creds: %+v", got)
	}
	// JSON view must not leak password but reports has_password.
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "secret") || !strings.Contains(string(b), `"has_password":true`) {
		t.Fatalf("bad source JSON: %s", b)
	}
	if !reg.RemoveManual(manual.ID) {
		t.Fatal("expected manual removal")
	}
	if _, ok := reg.Get(manual.ID); ok {
		t.Fatal("manual source still present")
	}
	if _, err := reg.AddManual("ftp", "bad host", 0, "", "", ""); err == nil {
		t.Fatal("invalid host should fail")
	}
}

func httptestUIContent(t *testing.T, srv *httptest.Server, name string) (*uiSource, int) {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	return &uiSource{Provider: name, Host: "127.0.0.1", Port: port}, port
}

func TestUIESBackend(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/_cat/indices":
			w.Write([]byte(`[{"index":"logs","docs.count":"2","store.size":"20","status":"open"},{"index":".kibana","docs.count":"1","store.size":"5","status":"open"}]`))
		case r.URL.Path == "/logs/_search":
			from, _ := strconv.Atoi(r.URL.Query().Get("from"))
			size, _ := strconv.Atoi(r.URL.Query().Get("size"))
			all := []map[string]any{
				{"_id": "doc1", "_index": "logs", "_source": map[string]any{"msg": "hello", "n": 1}},
				{"_id": "doc2", "_index": "logs", "_source": map[string]any{"msg": "world", "n": 2}},
			}
			if from > len(all) {
				from = len(all)
			}
			end := from + size
			if size <= 0 || end > len(all) {
				end = len(all)
			}
			json.NewEncoder(w).Encode(map[string]any{"hits": map[string]any{"total": map[string]any{"value": len(all)}, "hits": all[from:end]}})
		case r.URL.Path == "/logs/_doc/doc1":
			w.Write([]byte(`{"_index":"logs","_id":"doc1","_source":{"msg":"hello","n":1}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	src, _ := httptestUIContent(t, srv, "elasticsearch")
	b, err := newUIBackend(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx := context.Background()
	shares, err := b.Shares(ctx)
	if err != nil || len(shares) != 2 || shares[0].ID != ".kibana" || shares[1].ID != "logs" {
		t.Fatalf("shares=%+v err=%v", shares, err)
	}
	page, err := b.List(ctx, "logs", "", 0, 1)
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Name != "doc1" || page.Next != 1 || page.Total != 2 {
		t.Fatalf("page1=%+v err=%v", page, err)
	}
	page2, err := b.List(ctx, "logs", "", 1, 1)
	if err != nil || len(page2.Entries) != 1 || page2.Entries[0].Name != "doc2" || page2.Next != -1 {
		t.Fatalf("page2=%+v err=%v", page2, err)
	}
	content, err := b.Open(ctx, "logs", "doc1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(content.Reader)
	content.Reader.Close()
	if !strings.Contains(string(body), `"msg": "hello"`) {
		t.Fatalf("unexpected doc body: %s", body)
	}
}

func TestUICouchBackend(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_all_dbs":
			w.Write([]byte(`["notes","_users"]`))
		case "/notes/_all_docs":
			w.Write([]byte(`{"total_rows":2,"offset":0,"rows":[{"id":"note:1","key":"note:1"},{"id":"note:2","key":"note:2"}]}`))
		case "/notes/note:1":
			w.Write([]byte(`{"_id":"note:1","_rev":"1-abc","body":"hi"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	src, _ := httptestUIContent(t, srv, "couchdb")
	b, _ := newUIBackend(context.Background(), src)
	defer b.Close()
	shares, err := b.Shares(context.Background())
	if err != nil || len(shares) != 2 || shares[0].ID != "_users" {
		t.Fatalf("shares=%+v err=%v", shares, err)
	}
	res, err := b.List(context.Background(), "notes", "", 0, 200)
	if err != nil || len(res.Entries) != 2 || res.Next != -1 || res.Total != 2 {
		t.Fatalf("list=%+v err=%v", res, err)
	}
	c, err := b.Open(context.Background(), "notes", "note:1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(c.Reader)
	c.Reader.Close()
	if !strings.Contains(string(body), `"body": "hi"`) {
		t.Fatalf("body=%s", body)
	}
}

func TestUIMongoBackend(t *testing.T) {
	port := startTCPServer(t, handleMongo)
	src := &uiSource{Provider: "mongodb", Host: "127.0.0.1", Port: port}
	b, err := newUIBackend(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	shares, err := b.Shares(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var orders bool
	for _, s := range shares {
		if s.ID == "shop/orders" {
			orders = true
		}
	}
	if !orders {
		t.Fatalf("shop/orders share missing: %+v", shares)
	}
	page, err := b.List(context.Background(), "shop/orders", "", 0, 1)
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Path != "oid:6162636465666768696a6b6c" || page.Next != 1 {
		t.Fatalf("mongo page=%+v err=%v", page, err)
	}
	page2, err := b.List(context.Background(), "shop/orders", "", 1, 1)
	if err != nil || len(page2.Entries) != 1 || page2.Entries[0].Path != "num:7" || page2.Next != -1 {
		t.Fatalf("mongo page2=%+v err=%v", page2, err)
	}
	for _, tag := range []string{"oid:6162636465666768696a6b6c", "num:7"} {
		c, err := b.Open(context.Background(), "shop/orders", tag)
		if err != nil {
			t.Fatalf("open %s: %v", tag, err)
		}
		body, _ := io.ReadAll(c.Reader)
		c.Reader.Close()
		if tag == "num:7" && !strings.Contains(string(body), `"gadget"`) {
			t.Fatalf("numeric id doc wrong: %s", body)
		}
		if tag != "num:7" && !strings.Contains(string(body), `"widget"`) {
			t.Fatalf("objectid doc wrong: %s", body)
		}
	}
}

func TestUIRedisAndMemcachedBackends(t *testing.T) {
	// Redis
	rport := startTCPServer(t, handleRESP)
	rb, err := newUIBackend(context.Background(), &uiSource{Provider: "redis", Host: "127.0.0.1", Port: rport})
	if err != nil {
		t.Fatal(err)
	}
	defer rb.Close()
	shares, err := rb.Shares(context.Background())
	if err != nil || len(shares) != 2 || shares[0].ID != "db0" || shares[1].ID != "db2" {
		t.Fatalf("redis shares=%+v err=%v", shares, err)
	}
	p1, err := rb.List(context.Background(), "db0", "", 0, 200)
	if err != nil || len(p1.Entries) != 2 || p1.Next != 1 || p1.Entries[0].Name != "alpha" {
		t.Fatalf("redis p1=%+v err=%v", p1, err)
	}
	p2, err := rb.List(context.Background(), "db0", "", p1.Next, 200)
	if err != nil || len(p2.Entries) != 1 || p2.Entries[0].Name != "gamma" || p2.Next != -1 {
		t.Fatalf("redis p2=%+v err=%v", p2, err)
	}
	rc, err := rb.Open(context.Background(), "db0", "alpha")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(rc.Reader)
	rc.Reader.Close()
	if !strings.Contains(string(body), "value-of-alpha") || !strings.Contains(string(body), `"type": "string"`) {
		t.Fatalf("redis value=%s", body)
	}

	// Memcached
	mport := startTCPServer(t, handleMemcached(true))
	mb, err := newUIBackend(context.Background(), &uiSource{Provider: "memcached", Host: "127.0.0.1", Port: mport})
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close()
	mshares, err := mb.Shares(context.Background())
	if err != nil || len(mshares) != 1 || mshares[0].ID != "keys" {
		t.Fatalf("memcached shares=%+v err=%v", mshares, err)
	}
	ml, err := mb.List(context.Background(), "keys", "", 0, 100)
	if err != nil || len(ml.Entries) != 2 {
		t.Fatalf("memcached list=%+v err=%v", ml, err)
	}
	mc, err := mb.Open(context.Background(), "keys", "baz")
	if err != nil {
		t.Fatal(err)
	}
	mbody, _ := io.ReadAll(mc.Reader)
	mc.Reader.Close()
	if string(mbody) != "hello world" {
		t.Fatalf("memcached value=%q", mbody)
	}
}

// --- NFS mock -----------------------------------------------------------------

func testFattr3(typ uint32, size uint64) []byte {
	w := xdrWriter{}
	w.u32(typ)
	w.u32(0755)
	w.u32(1)
	w.u32(0)
	w.u32(0)
	w.u64(size) // size
	w.u64(size) // used
	w.u64(0)    // rdev
	w.u64(1)    // fsid
	w.u64(123)  // fileid
	for i := 0; i < 3; i++ {
		w.u64(1700000000)
		w.u32(0)
	}
	if len(w.b) != 96 {
		panic(fmt.Sprintf("fattr3 len %d", len(w.b)))
	}
	return w.b
}

func TestUINFSBackendMock(t *testing.T) {
	rootFH := []byte{1}
	docsFH := []byte{2}
	helloFH := []byte{3}
	helloData := []byte("hello nfs")
	var serverPort int
	serverPort = startTCPServer(t, func(conn net.Conn) {
		defer conn.Close()
		for {
			var hdr [4]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint32(hdr[:]) & 0x7fffffff)
			msg := make([]byte, n)
			if _, err := io.ReadFull(conn, msg); err != nil {
				return
			}
			r := &xdrReader{b: msg}
			xid := r.u32()
			_ = r.u32() // call
			_ = r.u32() // rpcvers
			prog := r.u32()
			_ = r.u32() // vers
			proc := r.u32()
			_ = r.u32() // cred flavor
			clen := int(r.u32())
			if clen > 0 {
				r.skip((clen + 3) &^ 3)
			}
			_ = r.u32() // verf flavor
			vlen := int(r.u32())
			if vlen > 0 {
				r.skip((vlen + 3) &^ 3)
			}
			args := &xdrReader{b: msg[r.pos:]}
			w := xdrWriter{}
			switch {
			case prog == rpcProgPortmap && proc == 3:
				_ = args.u32() // prog
				_ = args.u32() // vers
				_ = args.u32() // proto
				_ = args.u32() // port
				w.u32(uint32(serverPort))
			case prog == rpcProgMount && proc == 5: // EXPORT
				w.u32(1)
				w.str("/data")
				w.u32(0)
				w.u32(0)
			case prog == rpcProgMount && proc == 1: // MNT
				path := args.str()
				if path != "/data" {
					w.u32(13)
				} else {
					w.u32(0)
					w.opaque(rootFH)
					w.u32(1) // one auth flavor
					w.u32(0)
				}
			case prog == rpcProgNFS && proc == 3: // LOOKUP
				fh := args.opaque(1024)
				name := args.str()
				var out []byte
				if bytes.Equal(fh, rootFH) {
					if name == "docs" {
						out = docsFH
					} else if name == "hello.txt" {
						out = helloFH
					}
				}
				if out == nil {
					w.u32(2)
				} else {
					w.u32(0)
					w.opaque(out)
					w.opaque(testFattr3(1, uint64(len(helloData)))) // post_op_attr after fh ignored-ish
				}
			case prog == rpcProgNFS && proc == 1: // GETATTR
				fh := args.opaque(1024)
				w.u32(0)
				if bytes.Equal(fh, docsFH) {
					w.b = append(w.b, testFattr3(2, 4096)...)
				} else {
					w.b = append(w.b, testFattr3(1, uint64(len(helloData)))...)
				}
			case prog == rpcProgNFS && proc == 17: // READDIRPLUS
				fh := args.opaque(1024)
				_ = args.u64()
				_ = args.bytes(8)
				_ = args.u32()
				_ = args.u32()
				w.u32(0)
				w.b = append(w.b, make([]byte, 8)...) // cookieverf
				if bytes.Equal(fh, rootFH) {
					for i, ent := range []struct {
						name string
						fh   []byte
						typ  uint32
						size uint64
					}{{"docs", docsFH, 2, 4096}, {"hello.txt", helloFH, 1, uint64(len(helloData))}} {
						w.u32(1)
						w.u64(uint64(100 + i))
						w.str(ent.name)
						w.u64(uint64(i + 1))
						w.u32(1)
						w.b = append(w.b, testFattr3(ent.typ, ent.size)...)
						w.u32(1)
						w.opaque(ent.fh)
					}
				}
				w.u32(0)
				w.u32(1) // eof
			case prog == rpcProgNFS && proc == 6: // READ
				fh := args.opaque(1024)
				off := int(args.u64())
				count := int(args.u32())
				data := []byte(nil)
				if bytes.Equal(fh, helloFH) && off < len(helloData) {
					end := off + count
					if end > len(helloData) {
						end = len(helloData)
					}
					data = helloData[off:end]
				}
				w.u32(0)
				w.u32(uint32(len(data)))
				w.u32(1) // eof
				w.opaque(data)
			default:
				w.u32(10004)
			}
			conn.Write(xdrReplyCall(xid, prog, proc, w.b))
		}
	})
	old := rpcbindPort
	rpcbindPort = serverPort
	defer func() { rpcbindPort = old }()

	src := &uiSource{Provider: "nfs", Host: "127.0.0.1", Port: 2049}
	b, err := newUIBackend(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	shares, err := b.Shares(context.Background())
	if err != nil || len(shares) != 1 || shares[0].ID != "/data" {
		t.Fatalf("nfs shares=%+v err=%v", shares, err)
	}
	res, err := b.List(context.Background(), "/data", "", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 2 || res.Entries[0].Name != "docs" || res.Entries[0].Type != "dir" || res.Entries[1].Name != "hello.txt" || res.Entries[1].Size != int64(len(helloData)) {
		t.Fatalf("nfs list=%+v", res)
	}
	c, err := b.Open(context.Background(), "/data", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(c.Reader)
	c.Reader.Close()
	if err != nil || string(body) != string(helloData) || c.Size != int64(len(helloData)) {
		t.Fatalf("nfs read body=%q size=%d err=%v", body, c.Size, err)
	}
	empty, err := b.List(context.Background(), "/data", "docs", 0, 100)
	if err != nil || len(empty.Entries) != 0 {
		t.Fatalf("nfs docs dir=%+v err=%v", empty, err)
	}
}

func TestUIServerAndJobsES(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/_cat/indices":
			w.Write([]byte(`[{"index":"logs","docs.count":"2","store.size":"20","status":"open"}]`))
		case r.URL.Path == "/logs/_search":
			w.Write([]byte(`{"hits":{"total":{"value":2},"hits":[{"_id":"doc1","_index":"logs","_source":{"msg":"hello"}},{"_id":"doc2","_index":"logs","_source":{"msg":"world"}}]}}`))
		case r.URL.Path == "/logs/_doc/doc1":
			w.Write([]byte(`{"_id":"doc1","_source":{"msg":"hello"}}`))
		case r.URL.Path == "/logs/_doc/doc2":
			w.Write([]byte(`{"_id":"doc2","_source":{"msg":"world"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()
	_, port := httptestUIContent(t, mock, "elasticsearch")
	dest := t.TempDir()
	reg := newUIRegistry(filepath.Join(dest, "missing-results.txt"), filepath.Join(dest, "missing.db"))
	src, err := reg.AddManual("elasticsearch", "127.0.0.1", port, "", "", "mock-es")
	if err != nil {
		t.Fatal(err)
	}
	jm := newJobManager(reg, filepath.Join(dest, "downloads"))
	ui := &uiServer{reg: reg, jobs: jm, version: "test"}
	ts := httptest.NewServer(ui.Handler())
	defer ts.Close()

	get := func(path string) (*http.Response, []byte) {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, body
	}
	if resp, body := get("/"); resp.StatusCode != 200 || !strings.Contains(string(body), "Kitsune Share Browser") {
		t.Fatalf("index status=%d body=%s", resp.StatusCode, body)
	}
	if resp, body := get("/static/app.js"); resp.StatusCode != 200 || len(body) < 1000 {
		t.Fatalf("app.js status=%d len=%d", resp.StatusCode, len(body))
	}
	q := url.QueryEscape(src.ID)
	_, body := get("/api/shares?source=" + q)
	var shareResp struct{ Shares []uiShare }
	if err := json.Unmarshal(body, &shareResp); err != nil || len(shareResp.Shares) != 1 || shareResp.Shares[0].ID != "logs" {
		t.Fatalf("shares body=%s err=%v", body, err)
	}
	_, body = get("/api/list?source=" + q + "&share=logs&path=&offset=0&limit=200")
	var listResp uiListResult
	if err := json.Unmarshal(body, &listResp); err != nil || len(listResp.Entries) != 2 {
		t.Fatalf("list body=%s err=%v", body, err)
	}
	resp, body := get("/api/raw?source=" + q + "&share=logs&path=doc1&inline=1")
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"msg": "hello"`) || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("raw status=%d ct=%s body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}

	// Start recursive share copy and wait for it.
	reqBody := fmt.Sprintf(`{"source":%q,"share":"logs","path":"","type":"dir","name":"logs"}`, src.ID)
	resp, err = http.Post(ts.URL+"/api/copy", "application/json", strings.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var copyResp struct{ Job uiJob }
	if err := json.Unmarshal(cb, &copyResp); err != nil || copyResp.Job.ID == "" {
		t.Fatalf("copy response %d: %s err=%v", resp.StatusCode, cb, err)
	}
	deadline := time.Now().Add(8 * time.Second)
	var job uiJob
	for time.Now().Before(deadline) {
		_, jb := get("/api/jobs")
		var jr struct{ Jobs []uiJob }
		json.Unmarshal(jb, &jr)
		for _, j := range jr.Jobs {
			if j.ID == copyResp.Job.ID {
				job = j
			}
		}
		if job.Status != "" && job.Status != "running" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if job.Status != "done" || job.FilesDone != 2 {
		t.Fatalf("job did not finish cleanly: %+v", job)
	}
	destDir := filepath.Join(jm.destRoot, "elasticsearch", fmt.Sprintf("127.0.0.1_%d", port), "logs")
	for _, doc := range []string{"doc1", "doc2"} {
		data, err := os.ReadFile(filepath.Join(destDir, doc+".json"))
		if err != nil {
			t.Fatalf("copied doc %s missing: %v (job dest %s)", doc, err, job.Dest)
		}
		if !strings.Contains(string(data), `"msg"`) {
			t.Fatalf("copied doc %s wrong content: %s", doc, data)
		}
	}
	if _, err := os.Stat(filepath.Join(destDir, "dest should be", "x")); err == nil {
		t.Fatal("unreachable")
	}
}

func TestSafeLocalJoin(t *testing.T) {
	base := t.TempDir()
	p, err := safeLocalJoin(base, "ok", "file.txt")
	if err != nil || !strings.HasPrefix(p, base) {
		t.Fatalf("safe join: %q %v", p, err)
	}
	p, err = safeLocalJoin(base, "..", "..", "etc", "passwd")
	if err != nil {
		t.Fatal(err)
	}
	rel, _ := filepath.Rel(base, p)
	if !strings.HasPrefix(p, base+string(filepath.Separator)) || strings.Contains(rel, "..") || rel != filepath.Join("_", "_", "etc", "passwd") {
		t.Fatalf("traversal not sanitized: %q (rel %q)", p, rel)
	}
}
