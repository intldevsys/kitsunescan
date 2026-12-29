package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Redis
// ---------------------------------------------------------------------------

type redisError string

func (e redisError) Error() string { return string(e) }

func writeRESP(w io.Writer, args ...string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func readRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
}

func readRESP(r *bufio.Reader) (any, error) {
	line, err := readRESPLine(r)
	if err != nil {
		return nil, err
	}
	if line == "" {
		return nil, fmt.Errorf("empty RESP reply")
	}
	payload := line[1:]
	switch line[0] {
	case '+':
		return payload, nil
	case '-':
		return nil, redisError(payload)
	case ':':
		n, err := strconv.ParseInt(payload, 10, 64)
		return n, err
	case '$':
		n, err := strconv.Atoi(payload)
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(payload)
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		arr := make([]any, 0, n)
		for i := 0; i < n; i++ {
			v, err := readRESP(r)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unknown RESP prefix %q", line[0])
	}
}

func respString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

type redisDB struct {
	ID    int
	Keys  int
	Extra string
}

func parseRedisKeyspace(info string) []redisDB {
	var dbs []redisDB
	for _, line := range strings.Split(info, "\r\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "db") {
			continue
		}
		colon := strings.Index(line, ":")
		if colon < 3 {
			continue
		}
		id, err := strconv.Atoi(line[2:colon])
		if err != nil {
			continue
		}
		db := redisDB{ID: id}
		for _, part := range strings.Split(line[colon+1:], ",") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) != 2 {
				continue
			}
			if kv[0] == "keys" {
				db.Keys, _ = strconv.Atoi(kv[1])
			} else {
				db.Extra += kv[0] + "=" + kv[1] + " "
			}
		}
		dbs = append(dbs, db)
	}
	sort.Slice(dbs, func(i, j int) bool { return dbs[i].ID < dbs[j].ID })
	return dbs
}

func redisInfoField(info, key string) string {
	for _, line := range strings.Split(info, "\r\n") {
		if strings.HasPrefix(line, key+":") {
			return strings.TrimSpace(strings.TrimPrefix(line, key+":"))
		}
	}
	return ""
}

func scanRedis(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	conn, err := dialBounded(ctx, ep.Addr())
	if err != nil {
		return
	}
	defer conn.Close()
	rd := bufio.NewReaderSize(conn, 32*1024)

	call := func(args ...string) (any, error) {
		conn.SetDeadline(time.Now().Add(8 * time.Second))
		if err := writeRESP(conn, args...); err != nil {
			return nil, err
		}
		return readRESP(rd)
	}

	if _, err := call("PING"); err != nil {
		if _, ok := err.(redisError); ok && strings.Contains(strings.ToUpper(err.Error()), "NOAUTH") {
			em.Emit(artifactURL(ep, "/ [auth required]"))
		}
		return
	}

	infoReply, _ := call("INFO")
	info := respString(infoReply)
	version := redisInfoField(info, "redis_version")
	osName := redisInfoField(info, "os")
	keyspaceRaw := redisInfoField(info, "db0") // only for fallback display
	dbs := parseRedisKeyspace(info)
	var ks []string
	for _, db := range dbs {
		ks = append(ks, fmt.Sprintf("db%d:keys=%d", db.ID, db.Keys))
	}
	summary := "redis_version=" + version
	if osName != "" {
		summary += " os=" + truncateText(osName, 40)
	}
	if len(ks) > 0 {
		summary += " keyspace=" + strings.Join(ks, ",")
	} else if keyspaceRaw != "" {
		summary += " " + keyspaceRaw
	}
	if !em.Emit(artifactURL(ep, "/ ["+summary+"]")) {
		return
	}

	// Enumerate keys with non-blocking SCAN, only for databases INFO reported.
	for _, db := range dbs {
		if db.Keys <= 0 {
			continue
		}
		conn.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := call("SELECT", strconv.Itoa(db.ID)); err != nil {
			continue
		}
		cursor := "0"
		for {
			reply, err := call("SCAN", cursor, "COUNT", "1000")
			if err != nil {
				break
			}
			arr, ok := reply.([]any)
			if !ok || len(arr) < 2 {
				break
			}
			cursor = respString(arr[0])
			keys, _ := arr[1].([]any)
			for _, k := range keys {
				key := sanitizeArtifact(respString(k))
				if !em.Emit(artifactURL(ep, fmt.Sprintf("/db%d/%s", db.ID, key))) {
					return
				}
			}
			if cursor == "0" {
				break
			}
		}
	}
}

func sanitizeArtifact(s string) string {
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

// ---------------------------------------------------------------------------
// Memcached
// ---------------------------------------------------------------------------

type memcachedClient struct {
	conn *boundedConn
	rd   *bufio.Reader
}

func (m *memcachedClient) line() (string, error) {
	m.conn.SetDeadline(time.Now().Add(8 * time.Second))
	line, err := m.rd.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (m *memcachedClient) cmd(cmd string) error {
	m.conn.SetDeadline(time.Now().Add(8 * time.Second))
	_, err := io.WriteString(m.conn, cmd+"\r\n")
	return err
}

func memcachedStats(m *memcachedClient, cmd string) map[string]string {
	out := make(map[string]string)
	if err := m.cmd(cmd); err != nil {
		return out
	}
	for {
		line, err := m.line()
		if err != nil {
			return out
		}
		if line == "END" {
			return out
		}
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "STAT" {
			out[fields[1]] = fields[2]
		}
	}
}

func decodeMemcachedKey(k string) string {
	if decoded, err := url.PathUnescape(k); err == nil {
		return decoded
	}
	return k
}

func scanMemcached(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	conn, err := dialBounded(ctx, ep.Addr())
	if err != nil {
		return
	}
	defer conn.Close()
	m := &memcachedClient{conn: conn, rd: bufio.NewReaderSize(conn, 32*1024)}

	if err := m.cmd("version"); err != nil {
		return
	}
	versionLine, err := m.line()
	if err != nil {
		return
	}
	if !strings.HasPrefix(strings.ToUpper(versionLine), "VERSION") {
		return
	}
	version := strings.TrimSpace(versionLine[len("VERSION"):])

	stats := memcachedStats(m, "stats")
	if len(stats) == 0 {
		// Some proxies restrict stats; still report a live memcached.
		em.Emit(artifactURL(ep, "/ [version="+version+"]"))
		return
	}
	summary := fmt.Sprintf("version=%s curr_items=%s total_items=%s bytes=%s", version,
		stats["curr_items"], stats["total_items"], stats["bytes"])
	if !em.Emit(artifactURL(ep, "/ ["+summary+"]")) {
		return
	}

	emittedKeys := make(map[string]struct{})
	emitKey := func(rawKey string, extra string) bool {
		key := sanitizeArtifact(decodeMemcachedKey(rawKey))
		if key == "" {
			return true
		}
		if _, dup := emittedKeys[key]; dup {
			return true
		}
		emittedKeys[key] = struct{}{}
		path := "/key/" + key
		if extra != "" {
			path += " (" + extra + ")"
		}
		return em.Emit(artifactURL(ep, path))
	}

	// Modern memcached: lru_crawler metadump all gives key + metadata.
	if err := m.cmd("lru_crawler metadump all"); err == nil {
		for {
			line, err := m.line()
			if err != nil {
				break
			}
			if line == "END" {
				break
			}
			if strings.HasPrefix(line, "ERROR") || strings.HasPrefix(line, "CLIENT_ERROR") {
				break
			}
			if !strings.HasPrefix(line, "key=") {
				continue
			}
			fields := strings.Fields(line)
			keyField := strings.TrimPrefix(fields[0], "key=")
			extra := ""
			for _, f := range fields[1:] {
				if strings.HasPrefix(f, "exp=") {
					extra = f
					break
				}
			}
			if !emitKey(keyField, extra) {
				return
			}
		}
	}

	// Fallback / older servers: stats cachedump for each slab class.
	if len(emittedKeys) == 0 {
		items := memcachedStats(m, "stats items")
		slabs := make(map[int]struct{})
		for k := range items {
			// items:<slab>:number
			parts := strings.Split(k, ":")
			if len(parts) == 3 && parts[0] == "items" && parts[2] == "number" {
				if slab, err := strconv.Atoi(parts[1]); err == nil {
					slabs[slab] = struct{}{}
				}
			}
		}
		ids := make([]int, 0, len(slabs))
		for slab := range slabs {
			ids = append(ids, slab)
		}
		sort.Ints(ids)
		for _, slab := range ids {
			if err := m.cmd(fmt.Sprintf("stats cachedump %d 0", slab)); err != nil {
				break
			}
			for {
				line, err := m.line()
				if err != nil || line == "END" {
					break
				}
				if strings.HasPrefix(line, "ITEM ") {
					fields := strings.Fields(line)
					if len(fields) < 2 {
						continue
					}
					extra := ""
					if idx := strings.Index(line, " ["); idx >= 0 {
						extra = strings.TrimSuffix(strings.TrimSpace(line[idx+1:]), "]")
					}
					if !emitKey(fields[1], extra) {
						return
					}
				}
			}
		}
	}
}
