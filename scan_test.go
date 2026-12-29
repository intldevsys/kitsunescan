package main

import (
	"bufio"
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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func captureScanner(t *testing.T, name string, port int, run func(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter)) []string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "results-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	oldFile := resultsFile
	resultsFile = f
	defer func() {
		resultsFile = oldFile
		f.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	def := findServiceDef(name)
	ep := Endpoint{IP: "127.0.0.1", Port: port, Proto: def.Proto, Svc: def}
	ch := make(chan ScanResult, 20000)
	em := newEmitter(ctx, ep, ch)
	run(ctx, ep, &scanConfig{maxDepth: 3}, em)
	close(ch)
	var out []string
	for r := range ch {
		out = append(out, r.FilePath)
	}
	return out
}

func startTCPServer(t *testing.T, handler func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handler(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func hasArtifact(results []string, substr string) bool {
	for _, r := range results {
		if strings.Contains(r, substr) {
			return true
		}
	}
	return false
}

func requireArtifacts(t *testing.T, results []string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !hasArtifact(results, want) {
			t.Errorf("missing artifact containing %q in %v", want, results)
		}
	}
}

func handleRESP(conn net.Conn) {
	defer conn.Close()
	rd := bufio.NewReader(conn)
	writeBulk := func(s string) {
		fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(s), s)
	}
	db := 0
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		var args []string
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(line), "*%d", &n); err != nil {
			return
		}
		for i := 0; i < n; i++ {
			l, _ := rd.ReadString('\n')
			var ln int
			fmt.Sscanf(strings.TrimSpace(l), "$%d", &ln)
			buf := make([]byte, ln+2)
			io.ReadFull(rd, buf)
			args = append(args, string(buf[:ln]))
		}
		if len(args) == 0 {
			return
		}
		switch strings.ToUpper(args[0]) {
		case "PING":
			io.WriteString(conn, "+PONG\r\n")
		case "INFO":
			info := "# Server\r\nredis_version:7.2.4\r\nos:Linux 6.0\r\n# Keyspace\r\ndb0:keys=3,expires=0\r\ndb2:keys=1,expires=0\r\n"
			writeBulk(info)
		case "SELECT":
			db, _ = strconv.Atoi(args[1])
			io.WriteString(conn, "+OK\r\n")
		case "SCAN":
			if db == 0 {
				if args[1] == "0" {
					io.WriteString(conn, "*2\r\n$1\r\n1\r\n*2\r\n$5\r\nalpha\r\n$4\r\nbeta\r\n")
				} else {
					io.WriteString(conn, "*2\r\n$1\r\n0\r\n*1\r\n$5\r\ngamma\r\n")
				}
			} else {
				io.WriteString(conn, "*2\r\n$1\r\n0\r\n*1\r\n$5\r\nmykey\r\n")
			}
		case "TYPE":
			io.WriteString(conn, "+string\r\n")
		case "GET":
			writeBulk("value-of-" + args[1])
		case "TTL":
			io.WriteString(conn, ":3600\r\n")
		default:
			io.WriteString(conn, "+OK\r\n")
		}
	}
}

func TestScanRedisMock(t *testing.T) {
	port := startTCPServer(t, handleRESP)
	got := captureScanner(t, "redis", port, scanRedis)
	requireArtifacts(t, got, "redis://127.0.0.1:", "redis_version=7.2.4", "/db0/alpha", "/db0/beta", "/db0/gamma", "/db2/mykey")
}

func handleMemcached(metadump bool) func(net.Conn) {
	return func(conn net.Conn) {
		defer conn.Close()
		rd := bufio.NewReader(conn)
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.TrimSpace(line)
			switch {
			case cmd == "version":
				io.WriteString(conn, "VERSION 1.6.22\r\n")
			case cmd == "stats":
				io.WriteString(conn, "STAT curr_items 2\r\nSTAT total_items 9\r\nSTAT bytes 123\r\nEND\r\n")
			case cmd == "lru_crawler metadump all":
				if !metadump {
					io.WriteString(conn, "ERROR\r\n")
				} else {
					io.WriteString(conn, "key=foo%20bar exp=-1 la=1 cas=1 fetch=yes cls=1 size=10\r\nkey=baz exp=100 la=2 cas=2 fetch=no cls=1 size=20\r\nEND\r\n")
				}
			case cmd == "stats items":
				io.WriteString(conn, "STAT items:3:number 2\r\nSTAT items:3:age 10\r\nEND\r\n")
			case strings.HasPrefix(cmd, "stats cachedump"):
				io.WriteString(conn, "ITEM oldkey [9 b; 0 s]\r\nITEM otherkey [4 b; 0 s]\r\nEND\r\n")
			case strings.HasPrefix(cmd, "get "):
				key := strings.TrimSpace(strings.TrimPrefix(cmd, "get "))
				if key == "baz" {
					io.WriteString(conn, "VALUE baz 0 11\r\nhello world\r\nEND\r\n")
				} else {
					io.WriteString(conn, "END\r\n")
				}
			default:
				io.WriteString(conn, "ERROR\r\n")
			}
		}
	}
}

func TestScanMemcachedMetadump(t *testing.T) {
	port := startTCPServer(t, handleMemcached(true))
	got := captureScanner(t, "memcached", port, scanMemcached)
	requireArtifacts(t, got, "memcached://127.0.0.1:", "version=1.6.22", "/key/foo bar", "/key/baz")
}

func TestScanMemcachedCachedumpFallback(t *testing.T) {
	port := startTCPServer(t, handleMemcached(false))
	got := captureScanner(t, "memcached", port, scanMemcached)
	requireArtifacts(t, got, "memcached://127.0.0.1:", "version=1.6.22", "/key/oldkey", "/key/otherkey")
}

func httptestEndpoint(t *testing.T, srv *httptest.Server, name string) Endpoint {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	return Endpoint{IP: "127.0.0.1", Port: port, Proto: "tcp", Svc: findServiceDef(name)}
}

func captureHTTP(t *testing.T, name string, handler http.HandlerFunc, run func(context.Context, Endpoint, *scanConfig, *emitter)) []string {
	t.Helper()
	srv := httptest.NewServer(handler)
	defer srv.Close()
	f, _ := os.CreateTemp(t.TempDir(), "results-*.txt")
	old := resultsFile
	resultsFile = f
	defer func() { resultsFile = old; f.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ep := httptestEndpoint(t, srv, name)
	ch := make(chan ScanResult, 100)
	em := newEmitter(ctx, ep, ch)
	run(ctx, ep, &scanConfig{maxDepth: 3}, em)
	close(ch)
	var out []string
	for r := range ch {
		out = append(out, r.FilePath)
	}
	return out
}

func TestScanElasticsearchMock(t *testing.T) {
	got := captureHTTP(t, "elasticsearch", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			json.NewEncoder(w).Encode(map[string]any{
				"cluster_name": "test-cluster",
				"tagline":      "You Know, for Search",
				"version":      map[string]any{"number": "8.11.0"},
			})
		case r.URL.Path == "/_cat/indices":
			json.NewEncoder(w).Encode([]map[string]string{
				{"index": "logs-2026", "docs.count": "42", "store.size": "1024", "status": "open", "health": "green"},
				{"index": ".kibana", "docs.count": "1", "store.size": "10", "status": "open", "health": "yellow"},
			})
		default:
			http.NotFound(w, r)
		}
	}, scanElasticsearch)
	requireArtifacts(t, got, "elasticsearch://127.0.0.1:", "cluster=test-cluster version=8.11.0", "/logs-2026 (docs=42 size=1024 status=open)", "/.kibana")
}

func TestScanCouchDBMock(t *testing.T) {
	got := captureHTTP(t, "couchdb", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_all_dbs":
			json.NewEncoder(w).Encode([]string{"notes", "_users"})
		case "/notes":
			w.Write([]byte(`{"doc_count":2}`))
		case "/notes/_all_docs":
			w.Write([]byte(`{"rows":[{"id":"note:1","key":"note:1"},{"id":"note:2","key":"note:2"}]}`))
		case "/_users":
			w.Write([]byte(`{"doc_count":0}`))
		case "/_users/_all_docs":
			w.Write([]byte(`{"rows":[]}`))
		default:
			http.NotFound(w, r)
		}
	}, scanCouchDB)
	requireArtifacts(t, got, "couchdb://127.0.0.1:", "/notes (docs=2)", "/notes/note:1", "/notes/note:2", "/_users (docs=0)")
}

func TestScanDockerMock(t *testing.T) {
	got := captureHTTP(t, "docker", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			w.Write([]byte(`{"Version":"24.0.7","ApiVersion":"1.43","Os":"linux","Arch":"amd64"}`))
		case "/containers/json":
			w.Write([]byte(`[{"Id":"abcdef1234567890","Names":["/web"],"Image":"nginx:latest","State":"running","Status":"Up 2 hours"}]`))
		default:
			http.NotFound(w, r)
		}
	}, scanDocker)
	requireArtifacts(t, got, "docker://127.0.0.1:", "engine=24.0.7 api=1.43", "/containers/web (image=nginx:latest state=running status=Up 2 hours)")
}

// --- MongoDB mock ---------------------------------------------------------

func bsonArray(key string, docs ...[]byte) bsonElem {
	elems := make([]bsonElem, 0, len(docs))
	for i, d := range docs {
		elems = append(elems, bsonElem{key: strconv.Itoa(i), typ: 0x03, data: d})
	}
	return bsonElem{key: key, typ: 0x04, data: bsonDoc(elems...)}
}

func handleMongo(conn net.Conn) {
	defer conn.Close()
	for {
		hdr := make([]byte, 16)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		length := int(binary.LittleEndian.Uint32(hdr[0:4]))
		body := make([]byte, length-16)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		doc := body[5:] // flags(4) + kind(1)
		req, err := decodeBSONDoc(doc)
		if err != nil {
			return
		}
		var reply []byte
		db, _ := req["$db"].(string)
		switch {
		case req["isMaster"] != nil:
			reply = bsonDoc(bsonBool("ismaster", true), bsonBool("isWritablePrimary", true), bsonStr("version", "7.0.5"), bsonInt32("maxWireVersion", 21), bsonInt32("ok", 1))
		case req["listDatabases"] != nil:
			reply = bsonDoc(bsonInt32("ok", 1), bsonArray("databases", bsonDoc(bsonStr("name", "admin")), bsonDoc(bsonStr("name", "shop"))))
		case req["listCollections"] != nil:
			var batch [][]byte
			if db == "shop" {
				batch = append(batch, bsonDoc(bsonStr("name", "orders"), bsonStr("type", "collection")), bsonDoc(bsonStr("name", "users"), bsonStr("type", "collection")))
			}
			cursor := bsonDoc(bsonInt64("id", 0), bsonStr("ns", db+".$cmd.listCollections"), bsonArray("firstBatch", batch...))
			reply = bsonDoc(bsonInt32("ok", 1), bsonSubdoc("cursor", cursor))
		case req["count"] != nil:
			coll, _ := req["count"].(string)
			n := 0
			if db == "shop" && coll == "orders" {
				n = 2
			}
			reply = bsonDoc(bsonInt32("ok", 1), bsonInt32("n", int32(n)))
		case req["find"] != nil:
			coll, _ := req["find"].(string)
			// Two deterministic docs with ObjectId, int32 and string fields.
			doc1 := bsonDoc(bsonElem{key: "_id", typ: 0x07, data: []byte("abcdefghijkl")}, bsonStr("name", "widget"), bsonInt32("qty", 3))
			doc2 := bsonDoc(bsonInt64("_id", 7), bsonStr("name", "gadget"), bsonInt32("qty", 9))
			var docs [][]byte
			if db == "shop" && coll == "orders" {
				docs = [][]byte{doc1, doc2}
			}
			if filter, ok := req["filter"].(map[string]any); ok {
				if idv, has := filter["_id"]; has && len(docs) == 2 {
					if oid, ok := idv.(bsonObjectID); ok && string(oid) == "6162636465666768696a6b6c" {
						docs = [][]byte{doc1}
					} else if n, ok := idv.(int64); ok && n == 7 {
						docs = [][]byte{doc2}
					} else if _, ok := idv.(bsonObjectID); !ok {
						if _, isInt := idv.(int64); !isInt {
							docs = nil
						}
					}
				}
			}
			skip := int(bsonInt64Val(req["skip"]))
			lim := int(bsonInt64Val(req["limit"]))
			if lim <= 0 {
				lim = len(docs)
			}
			if skip < 0 {
				skip = 0
			}
			if skip > len(docs) {
				skip = len(docs)
			}
			end := skip + lim
			if end > len(docs) {
				end = len(docs)
			}
			batch := docs[skip:end]
			cursor := bsonDoc(bsonInt64("id", 0), bsonStr("ns", db+"."+coll), bsonArray("firstBatch", batch...))
			reply = bsonDoc(bsonInt32("ok", 1), bsonSubdoc("cursor", cursor))
		default:
			reply = bsonDoc(bsonInt32("ok", 0), bsonStr("errmsg", "CommandNotFound"))
		}
		resp := make([]byte, 21+len(reply))
		binary.LittleEndian.PutUint32(resp[0:4], uint32(len(resp)))
		binary.LittleEndian.PutUint32(resp[4:8], 1)
		binary.LittleEndian.PutUint32(resp[8:12], binary.LittleEndian.Uint32(hdr[4:8]))
		binary.LittleEndian.PutUint32(resp[12:16], 2013)
		resp[20] = 0 // kind 0, flags zero
		copy(resp[21:], reply)
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func TestScanMongoDBMock(t *testing.T) {
	port := startTCPServer(t, handleMongo)
	got := captureScanner(t, "mongodb", port, scanMongoDB)
	requireArtifacts(t, got, "mongodb://127.0.0.1:", "maxWireVersion=21", "/admin", "/shop", "/shop/orders (collection)", "/shop/users (collection)")
}

// --- rsync mock -----------------------------------------------------------

func TestScanRsyncModulesMock(t *testing.T) {
	var mu sync.Mutex
	conns := 0
	port := startTCPServer(t, func(conn net.Conn) {
		mu.Lock()
		conns++
		n := conns
		mu.Unlock()
		if n > 1 {
			// The optional rsync client child connection: just drop it.
			conn.Close()
			return
		}
		defer conn.Close()
		rd := bufio.NewReader(conn)
		if _, err := rd.ReadString('\n'); err != nil { // client greeting
			return
		}
		io.WriteString(conn, "@RSYNCD: 31.0\n")
		line, _ := rd.ReadString('\n')
		if strings.TrimSpace(line) != "#list" {
			return
		}
		io.WriteString(conn, "notes\tteam notes\nfiles\tpublic files\n@RSYNCD: EXIT\n")
	})
	got := captureScanner(t, "rsync", port, scanRsync)
	requireArtifacts(t, got, "rsync://127.0.0.1:", "/notes (team notes)", "/files (public files)")
}

// --- VNC / ZooKeeper / MySQL mocks ---------------------------------------

func TestScanVNCMock(t *testing.T) {
	port := startTCPServer(t, func(conn net.Conn) {
		defer conn.Close()
		io.WriteString(conn, "RFB 003.008\n")
		ver := make([]byte, 12)
		if _, err := io.ReadFull(conn, ver); err != nil {
			return
		}
		conn.Write([]byte{1, 1}) // one security type: None
		sel := make([]byte, 2)
		if _, err := io.ReadFull(conn, sel); err != nil {
			return
		}
		head := make([]byte, 24)
		binary.BigEndian.PutUint16(head[0:2], 1920)
		binary.BigEndian.PutUint16(head[2:4], 1080)
		binary.BigEndian.PutUint32(head[20:24], uint32(len("Test Desktop")))
		conn.Write(head)
		conn.Write([]byte("Test Desktop"))
	})
	got := captureScanner(t, "vnc", port, scanVNC)
	requireArtifacts(t, got, "vnc://127.0.0.1:", "RFB 003.008 no-auth 1920x1080", `desktop="Test Desktop"`)
}

func TestScanZooKeeperMock(t *testing.T) {
	port := startTCPServer(t, func(conn net.Conn) {
		defer conn.Close()
		rd := bufio.NewReader(conn)
		line, _ := rd.ReadString('\n')
		if strings.TrimSpace(line) == "srvr" {
			io.WriteString(conn, "Zookeeper version: 3.8.1-fake, built on 2026\nLatency min/avg/max: 0/1/5\nReceived: 10\nSent: 9\nConnections: 5\nOutstanding: 0\nZxid: 0x100\nMode: standalone\nNode count: 12\n")
		}
	})
	got := captureScanner(t, "zookeeper", port, scanZooKeeper)
	requireArtifacts(t, got, "zookeeper://127.0.0.1:", "mode=standalone", "version=3.8.1-fake", "connections=5")
}

func mysqlPacket(seq byte, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	out[0] = byte(len(payload))
	out[1] = byte(len(payload) >> 8)
	out[2] = byte(len(payload) >> 16)
	out[3] = seq
	copy(out[4:], payload)
	return out
}

func TestScanMySQLMock(t *testing.T) {
	port := startTCPServer(t, func(conn net.Conn) {
		defer conn.Close()
		rd := bufio.NewReader(conn)
		caps := uint32(mysqlClientLongPassword | mysqlClientLongFlag | mysqlClientProtocol41 | mysqlClientTransactions | mysqlClientSecureConnection | mysqlClientMultiResults | mysqlClientPluginAuth)
		hs := []byte{10}
		hs = append(hs, "8.0.36-fake"...)
		hs = append(hs, 0)
		hs = append(hs, 1, 2, 3, 4)                     // conn id
		hs = append(hs, "abcdefgh"...)                  // salt1
		hs = append(hs, 0)                              // filler
		hs = append(hs, byte(caps), byte(caps>>8))      // cap low
		hs = append(hs, 45)                             // charset
		hs = append(hs, 2, 0)                           // status
		hs = append(hs, byte(caps>>16), byte(caps>>24)) // cap high
		hs = append(hs, 21)                             // auth plugin data len
		hs = append(hs, make([]byte, 10)...)            // reserved
		hs = append(hs, "ijklmnopqrst"...)              // salt2 12 + null? 13 bytes
		hs = append(hs, 0)
		hs = append(hs, "mysql_native_password"...)
		hs = append(hs, 0)
		conn.Write(mysqlPacket(0, hs))

		hdr := make([]byte, 4)
		if _, err := io.ReadFull(rd, hdr[:]); err != nil {
			return
		}
		n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		io.CopyN(io.Discard, rd, int64(n))
		// OK packet
		conn.Write(mysqlPacket(2, []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}))

		// COM_QUERY SHOW DATABASES (seq 0)
		if _, err := io.ReadFull(rd, hdr[:]); err != nil {
			return
		}
		n = int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		q := make([]byte, n)
		io.ReadFull(rd, q)
		if len(q) == 0 || q[0] != 0x03 || !strings.Contains(string(q), "SHOW DATABASES") {
			return
		}
		conn.Write(mysqlPacket(1, []byte{0x01}))                                        // one column
		conn.Write(mysqlPacket(2, []byte{0x03, 'd', 'e', 'f', 0, 0, 0, 0, 0, 0, 0, 0})) // column def (ignored)
		conn.Write(mysqlPacket(3, []byte{0xfe, 0x00, 0x00, 0x02, 0x00}))                // EOF columns
		conn.Write(mysqlPacket(4, append([]byte{4}, []byte("shop")...)))
		conn.Write(mysqlPacket(5, append([]byte{18}, []byte("information_schema")...)))
		conn.Write(mysqlPacket(6, []byte{0xfe, 0x00, 0x00, 0x02, 0x00})) // EOF rows
	})
	got := captureScanner(t, "mysql", port, scanMySQL)
	requireArtifacts(t, got, "mysql://127.0.0.1:", "version=8.0.36-fake root:empty-password", "/db/shop", "/db/information_schema")
}

// --- NFS mock -------------------------------------------------------------

func xdrReplyCall(xid, prog, proc uint32, results []byte) []byte {
	w := xdrWriter{}
	w.u32(xid)
	w.u32(1) // REPLY
	w.u32(0) // accepted
	w.u32(0)
	w.u32(0) // verifier null
	w.u32(0) // accept success
	w.b = append(w.b, results...)
	frame := make([]byte, 4+len(w.b))
	binary.BigEndian.PutUint32(frame[:4], 0x80000000|uint32(len(w.b)))
	copy(frame[4:], w.b)
	return frame
}

func TestScanNFSMock(t *testing.T) {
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
			_ = r.u32()
			_ = r.u32()
			_ = r.u32()
			_ = r.u32()
			switch {
			case prog == rpcProgPortmap && proc == 3:
				w := xdrWriter{}
				w.u32(uint32(serverPort))
				conn.Write(xdrReplyCall(xid, prog, proc, w.b))
			case prog == rpcProgMount && proc == 5:
				w := xdrWriter{}
				// export 1: /data (open)
				w.u32(1) // another export follows
				w.str("/data")
				w.u32(0) // no groups
				// export 2: /backup (restricted)
				w.u32(1)
				w.str("/backup")
				w.u32(1)
				w.str("10.0.0.0/8")
				w.u32(0) // end groups
				// sentinel
				w.u32(0)
				conn.Write(xdrReplyCall(xid, prog, proc, w.b))
			default:
				conn.Write(xdrReplyCall(xid, prog, proc, nil))
			}
		}
	})
	oldPort := rpcbindPort
	rpcbindPort = serverPort
	defer func() { rpcbindPort = oldPort }()
	got := captureScanner(t, "nfs", 2049, scanNFS)
	requireArtifacts(t, got, "nfs://127.0.0.1:2049/data", "nfs://127.0.0.1:2049/backup (to: 10.0.0.0/8)")
}

func TestServiceSelectionAndEndpointKeys(t *testing.T) {
	sel, err := parseServiceSelection("ftp,redis:6380,memcached")
	if err != nil {
		t.Fatal(err)
	}
	if !sel.explicit {
		t.Fatal("multi-service selection must use explicit lines")
	}
	if sel.portSpec != "21,6380,11211" {
		t.Fatalf("portSpec = %q", sel.portSpec)
	}
	cases := []struct {
		line string
		key  string
		file string
	}{
		{"203.0.113.7", "203.0.113.7", "203.0.113.7:21"},
		{"203.0.113.7:6380", "203.0.113.7:6380", "203.0.113.7:6380"},
		{"203.0.113.7:11211", "203.0.113.7:11211", "203.0.113.7:11211"},
	}
	for _, c := range cases {
		ep, ok := sel.parseEndpointLine(c.line)
		if !ok {
			t.Fatalf("failed to parse %q", c.line)
		}
		if ep.LedgerKey() != c.key || ep.FileLine(sel.explicit) != c.file {
			t.Fatalf("%q -> key=%q file=%q, want %q %q", c.line, ep.LedgerKey(), ep.FileLine(sel.explicit), c.key, c.file)
		}
	}
	if _, ok := sel.parseEndpointLine("203.0.113.7:9999"); ok {
		t.Fatal("unselected port should not parse")
	}

	single, err := parseServiceSelection("redis")
	if err != nil {
		t.Fatal(err)
	}
	if single.explicit {
		t.Fatal("single service should use bare IP lines like legacy FTP")
	}
	ep, ok := single.parseEndpointLine("203.0.113.9")
	if !ok || ep.Port != 6379 || ep.Svc.Name != "redis" || ep.FileLine(false) != "203.0.113.9" {
		t.Fatalf("single redis parse: %+v ok=%v", ep, ok)
	}
	ep, ok = single.parseEndpointLine("203.0.113.9:6379")
	if !ok || ep.LedgerKey() != "203.0.113.9:6379" {
		t.Fatalf("explicit endpoint parse: %+v ok=%v", ep, ok)
	}

	if _, err := parseServiceSelection("ftp,redis:21"); err == nil {
		t.Fatal("port conflict should error")
	}
	if _, err := parseServiceSelection("nope"); err == nil {
		t.Fatal("unknown service should error")
	}
	all, err := parseServiceSelection("all")
	if err != nil {
		t.Fatal(err)
	}
	if len(all.items) != len(serviceDefs) {
		t.Fatalf("all selected %d services, want %d", len(all.items), len(serviceDefs))
	}
	for _, want := range []string{"21", "6379", "11211", "27017", "9200", "5984", "2375", "445", "873", "2049", "5900", "2181", "3306"} {
		if !strings.Contains(","+all.portSpec+",", ","+want+",") {
			t.Errorf("all portSpec missing %s: %s", want, all.portSpec)
		}
	}
}

func TestEndpointLedgerSemantics(t *testing.T) {
	path := t.TempDir() + "/scanned.db"
	db, err := openScanDB(path)
	if err != nil {
		t.Fatal(err)
	}
	ftp := Endpoint{IP: "203.0.113.5", Port: 21, Proto: "tcp", Svc: findServiceDef("ftp")}
	redis := Endpoint{IP: "203.0.113.5", Port: 6379, Proto: "tcp", Svc: findServiceDef("redis")}
	db.markScanned(ftp.LedgerKey())
	db.markScanned(redis.LedgerKey())
	if !db.contains(ftp.LedgerKey()) || !db.contains(redis.LedgerKey()) {
		t.Fatal("both endpoints should be recorded")
	}
	if db.contains("203.0.113.5:11211") {
		t.Fatal("unrelated service on same IP must not be skipped by FTP entry")
	}
	db.Close()

	db2, err := openScanDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if !db2.contains("203.0.113.5") || !db2.contains("203.0.113.5:6379") {
		t.Fatalf("endpoint keys did not persist")
	}
	// CIDR skips every service in range.
	if _, err := fmt.Fprintln(db2.file, "198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	// Reload to pick up CIDR added to file.
	db2.Close()
	db3, _ := openScanDB(path)
	defer db3.Close()
	if !db3.contains("198.51.100.7:6379") {
		t.Fatal("CIDR should skip non-FTP endpoints too")
	}
}

func TestParseMasscanOpen(t *testing.T) {
	o, ok := parseMasscanOpen("open tcp 6379 203.0.113.7 1700000000")
	if !ok || o.IP != "203.0.113.7" || o.Port != 6379 || o.Proto != "tcp" {
		t.Fatalf("tcp parse: %+v %v", o, ok)
	}
	o, ok = parseMasscanOpen("open udp 161 203.0.113.8 1700000001")
	if !ok || o.IP != "203.0.113.8" || o.Port != 161 || o.Proto != "udp" {
		t.Fatalf("udp parse: %+v %v", o, ok)
	}
	if _, ok := parseMasscanOpen("closed tcp 21 203.0.113.7 1"); ok {
		t.Fatal("closed should not parse")
	}
}

func TestSMBMalformedReplyIsSkippedNotPanic(t *testing.T) {
	port := startTCPServer(t, func(conn net.Conn) {
		defer conn.Close()
		// Small forged SMB2 error packet: go-smb2 v1.1.0's acceptError calls
		// PacketCodec.Data() -> p[64:] on this 35-byte packet and panics.
		pkt := make([]byte, 35)
		copy(pkt[0:4], []byte{0xfe, 'S', 'M', 'B'})
		pkt[4] = 64
		binary.LittleEndian.PutUint32(pkt[8:12], 0xC0000022) // STATUS_ACCESS_DENIED
		// command stays 0 (SMB2_NEGOTIATE)
		frame := append([]byte{0, 0, 0, byte(len(pkt))}, pkt...)
		conn.Write(frame)
		time.Sleep(200 * time.Millisecond)
	})
	got := captureScanner(t, "smb", port, scanSMB)
	if len(got) != 0 {
		t.Fatalf("expected malformed SMB host to be skipped, got %v", got)
	}
}

func TestScanEndpointRecoversHandlerPanic(t *testing.T) {
	svc := &serviceDef{
		Name:  "panic-test",
		Port:  1,
		Proto: "tcp",
		Scan: func(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
			panic("forged reply panicked handler")
		},
	}
	ep := Endpoint{IP: "203.0.113.50", Port: 1, Proto: "tcp", Svc: svc}
	ch := make(chan ScanResult, 4)
	scanEndpoint(context.Background(), ep, &scanConfig{maxDepth: 1}, ch)
	select {
	case r := <-ch:
		t.Fatalf("unexpected result after recovered panic: %+v", r)
	default:
	}
}

// Reproduces the receiver-goroutine panic from forged compound headers:
// valid SMB2 negotiate response whose NextCommand points exactly at EOF
// (next fragment has len/cap 0 -> old PacketCodec.NextCommand panics [:24]).
func TestSMBReceiverMalformedNextCommandNoPanic(t *testing.T) {
	buildNegotiateResp := func(next uint32) []byte {
		pkt := make([]byte, 128)
		copy(pkt[0:4], []byte{0xfe, 'S', 'M', 'B'})
		binary.LittleEndian.PutUint16(pkt[4:6], 64) // header structure size
		binary.LittleEndian.PutUint32(pkt[20:24], next)
		// header MessageId 0 matches first negotiate request
		body := pkt[64:]
		binary.LittleEndian.PutUint16(body[0:2], 65)     // NegotiateResponse StructureSize
		binary.LittleEndian.PutUint16(body[4:6], 0x0210) // SMB 2.1 dialect
		frame := make([]byte, 4+len(pkt))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(pkt)))
		copy(frame[4:], pkt)
		return frame
	}
	port := startTCPServer(t, func(conn net.Conn) {
		defer conn.Close()
		buf := make([]byte, 64*1024)
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(buf)               // negotiate request
		conn.Write(buildNegotiateResp(128)) // NextCommand = EOF -> empty next fragment
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(buf) // optional session setup
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Must return an error (server hangs up) without a receiver-goroutine panic.
	if sess, conn, err := dialSMBSession(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), "guest", ""); err == nil {
		sess.Logoff()
		conn.Close()
	}
	// Full scanner path also completes cleanly.
	got := captureScanner(t, "smb", port, scanSMB)
	if len(got) != 0 {
		t.Fatalf("unexpected results from malformed SMB server: %v", got)
	}
}
