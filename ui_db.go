package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

func uiHTTP(ctx context.Context, method, rawurl string, body []byte) (int, []byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, rawurl, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "kitsuneui/1.0")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := probeHTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024*1024))
	return resp.StatusCode, data, err
}

func uiHTTPError(status int, body []byte) error {
	msg := strings.TrimSpace(string(body))
	if len(msg) > 200 {
		msg = msg[:200] + "..."
	}
	return fmt.Errorf("HTTP %d: %s", status, msg)
}

const uiDBPageDefault = 200

func clampPage(limit int) int {
	if limit <= 0 {
		return uiDBPageDefault
	}
	if limit > 1000 {
		return 1000
	}
	return limit
}

// ---------------------------------------------------------------------------
// Elasticsearch
// ---------------------------------------------------------------------------

type esUI struct{ src *uiSource }

func (e *esUI) base() string { return "http://" + e.src.Addr() }
func (e *esUI) Close() error { return nil }

func (e *esUI) Shares(ctx context.Context) ([]uiShare, error) {
	status, body, err := uiHTTP(ctx, http.MethodGet, e.base()+"/_cat/indices?format=json&bytes=b&h=index,docs.count,store.size,health,status", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, uiHTTPError(status, body)
	}
	var rows []map[string]any
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}
	out := make([]uiShare, 0, len(rows))
	for _, row := range rows {
		idx := jsonString(row, "index")
		if idx == "" {
			continue
		}
		detail := ""
		if d := jsonString(row, "docs.count"); d != "" {
			detail = "docs=" + d
		}
		if sz := jsonString(row, "store.size"); sz != "" {
			detail += " size=" + sz
		}
		if st := jsonString(row, "status"); st != "" {
			detail += " status=" + st
		}
		out = append(out, uiShare{ID: idx, Name: idx, Kind: "index", Detail: strings.TrimSpace(detail)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func parseESTotal(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case map[string]any:
		if n, ok := x["value"].(float64); ok {
			return int(n)
		}
	}
	return -1
}

func (e *esUI) List(ctx context.Context, share, rel string, offset, limit int) (uiListResult, error) {
	limit = clampPage(limit)
	q := url.Values{}
	q.Set("size", strconv.Itoa(limit))
	q.Set("from", strconv.Itoa(offset))
	q.Set("sort", "_doc")
	endpoint := e.base() + "/" + url.PathEscape(share) + "/_search?" + q.Encode()
	status, body, err := uiHTTP(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return uiListResult{}, err
	}
	if status != http.StatusOK {
		// Older/odd clusters may reject _doc sort.
		q.Del("sort")
		endpoint = e.base() + "/" + url.PathEscape(share) + "/_search?" + q.Encode()
		status, body, err = uiHTTP(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return uiListResult{}, err
		}
		if status != http.StatusOK {
			return uiListResult{}, uiHTTPError(status, body)
		}
	}
	var resp struct {
		Hits struct {
			Total any `json:"total"`
			Hits  []struct {
				ID     string          `json:"_id"`
				Index  string          `json:"_index"`
				Source json.RawMessage `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return uiListResult{}, err
	}
	total := parseESTotal(resp.Hits.Total)
	entries := make([]uiEntry, 0, len(resp.Hits.Hits))
	for _, h := range resp.Hits.Hits {
		src := strings.TrimSpace(string(h.Source))
		entries = append(entries, uiEntry{Name: h.ID, Path: h.ID, Type: "doc", Size: int64(len(src)), Extra: "elasticsearch doc"})
	}
	next := -1
	if len(entries) == limit {
		if total >= 0 {
			if offset+len(entries) < total {
				next = offset + len(entries)
			}
		} else {
			next = offset + len(entries)
		}
	}
	return uiListResult{Entries: entries, Total: total, Next: next}, nil
}

func (e *esUI) Open(ctx context.Context, share, id string) (uiContent, error) {
	endpoint := e.base() + "/" + url.PathEscape(share) + "/_doc/" + url.PathEscape(id)
	status, body, err := uiHTTP(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return uiContent{}, err
	}
	if status != http.StatusOK {
		// ES 6 and earlier use a typed endpoint; fall back to a search by _id.
		query := map[string]any{"query": map[string]any{"ids": map[string]any{"values": []string{id}}}, "size": 1}
		qb, _ := json.Marshal(query)
		status, body, err = uiHTTP(ctx, http.MethodPost, e.base()+"/"+url.PathEscape(share)+"/_search", qb)
		if err != nil || status != http.StatusOK {
			return uiContent{}, uiHTTPError(status, body)
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return uiContent{}, err
	}
	if src, ok := doc["_source"]; ok {
		return uiBytesReader(uiPrettyJSON(src), id+".json", "application/json"), nil
	}
	return uiBytesReader(uiPrettyJSON(doc), id+".json", "application/json"), nil
}

// ---------------------------------------------------------------------------
// CouchDB
// ---------------------------------------------------------------------------

type couchUI struct{ src *uiSource }

func (c *couchUI) base() string { return "http://" + c.src.Addr() }
func (c *couchUI) Close() error { return nil }

func (c *couchUI) Shares(ctx context.Context) ([]uiShare, error) {
	status, body, err := uiHTTP(ctx, http.MethodGet, c.base()+"/_all_dbs", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, uiHTTPError(status, body)
	}
	var dbs []string
	if err := json.Unmarshal(body, &dbs); err != nil {
		return nil, err
	}
	sort.Strings(dbs)
	out := make([]uiShare, 0, len(dbs))
	for _, db := range dbs {
		out = append(out, uiShare{ID: db, Name: db, Kind: "database"})
	}
	return out, nil
}

func (c *couchUI) List(ctx context.Context, share, rel string, offset, limit int) (uiListResult, error) {
	limit = clampPage(limit)
	q := url.Values{}
	q.Set("include_docs", "false")
	q.Set("limit", strconv.Itoa(limit))
	q.Set("skip", strconv.Itoa(offset))
	endpoint := c.base() + "/" + url.PathEscape(share) + "/_all_docs?" + q.Encode()
	status, body, err := uiHTTP(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return uiListResult{}, err
	}
	if status != http.StatusOK {
		return uiListResult{}, uiHTTPError(status, body)
	}
	var resp struct {
		TotalRows int `json:"total_rows"`
		Offset    int `json:"offset"`
		Rows      []struct {
			ID    string `json:"id"`
			Key   string `json:"key"`
			Value struct {
				Deleted bool `json:"deleted"`
			} `json:"value"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return uiListResult{}, err
	}
	entries := make([]uiEntry, 0, len(resp.Rows))
	for _, row := range resp.Rows {
		id := row.ID
		if id == "" {
			id = row.Key
		}
		if id == "" {
			continue
		}
		extra := "couchdb doc"
		if row.Value.Deleted {
			extra = "deleted"
		}
		entries = append(entries, uiEntry{Name: id, Path: id, Type: "doc", Extra: extra})
	}
	next := -1
	if offset+len(entries) < resp.TotalRows && len(entries) > 0 {
		next = offset + len(entries)
	}
	return uiListResult{Entries: entries, Total: resp.TotalRows, Next: next}, nil
}

func (c *couchUI) Open(ctx context.Context, share, id string) (uiContent, error) {
	endpoint := c.base() + "/" + url.PathEscape(share) + "/" + url.PathEscape(id)
	status, body, err := uiHTTP(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return uiContent{}, err
	}
	if status != http.StatusOK {
		return uiContent{}, uiHTTPError(status, body)
	}
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return uiBytesReader(body, id+".json", "application/json"), nil
	}
	return uiBytesReader(uiPrettyJSON(doc), id+".json", "application/json"), nil
}

// ---------------------------------------------------------------------------
// MongoDB
// ---------------------------------------------------------------------------

type mongoUI struct {
	src  *uiSource
	sess *mongoSession
}

func newMongoUI(ctx context.Context, src *uiSource) (*mongoUI, error) {
	s, err := newMongoSession(ctx, src.Addr())
	if err != nil {
		return nil, err
	}
	return &mongoUI{src: src, sess: s}, nil
}

func (m *mongoUI) Close() error {
	if m.sess != nil {
		m.sess.close()
	}
	return nil
}

func (m *mongoUI) Shares(ctx context.Context) ([]uiShare, error) {
	reply, err := m.sess.command("admin", "listDatabases", bsonBool("nameOnly", true))
	if err != nil {
		return nil, err
	}
	if bsonNum(reply["ok"]) != 1 {
		return nil, fmt.Errorf("mongodb listDatabases: %s", mongoErrorText(reply))
	}
	rawDBs, _ := reply["databases"].([]any)
	var out []uiShare
	for _, item := range rawDBs {
		doc, ok := item.(map[string]any)
		if !ok {
			continue
		}
		db, _ := doc["name"].(string)
		if db == "" {
			continue
		}
		creply, err := m.sess.command(db, "listCollections", bsonBool("nameOnly", true), bsonSubdoc("cursor", bsonDoc(bsonInt32("batchSize", 1000))))
		if err != nil || bsonNum(creply["ok"]) != 1 {
			continue
		}
		batch, cursorID, _ := mongoCursorDocs(creply)
		add := func(items []any) {
			for _, it := range items {
				cd, ok := it.(map[string]any)
				if !ok {
					continue
				}
				name, _ := cd["name"].(string)
				if name == "" {
					continue
				}
				ctype, _ := cd["type"].(string)
				out = append(out, uiShare{ID: db + "/" + name, Name: db + "." + name, Kind: "collection", Detail: ctype})
			}
		}
		add(batch)
		for cursorID != 0 {
			more, err := m.sess.command(db, "getMore", bsonInt64("getMore", cursorID), bsonStr("collection", "$cmd.listCollections"))
			if err != nil || bsonNum(more["ok"]) != 1 {
				break
			}
			var next []any
			next, cursorID, _ = mongoCursorDocs(more)
			add(next)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func mongoIDTag(v any) string {
	switch x := v.(type) {
	case bsonObjectID:
		return "oid:" + string(x)
	case string:
		return "str:" + x
	case int32:
		return "num:" + strconv.FormatInt(int64(x), 10)
	case int64:
		return "num:" + strconv.FormatInt(x, 10)
	case float64:
		return "num:" + strconv.FormatFloat(x, 'g', -1, 64)
	case bool:
		return "bool:" + strconv.FormatBool(x)
	case nil:
		return "null:"
	default:
		b, _ := json.Marshal(x)
		return "json:" + string(b)
	}
}

func mongoIDDisplay(v any) string {
	switch x := v.(type) {
	case bsonObjectID:
		return string(x)
	case string:
		return x
	default:
		return fmt.Sprint(v)
	}
}

func mongoIDFilter(tag string) (bsonElem, error) {
	switch {
	case strings.HasPrefix(tag, "oid:"):
		raw, err := hex.DecodeString(strings.TrimPrefix(tag, "oid:"))
		if err != nil || len(raw) != 12 {
			return bsonElem{}, errors.New("invalid ObjectId")
		}
		return bsonElem{key: "_id", typ: 0x07, data: raw}, nil
	case strings.HasPrefix(tag, "str:"):
		return bsonStr("_id", strings.TrimPrefix(tag, "str:")), nil
	case strings.HasPrefix(tag, "num:"):
		numStr := strings.TrimPrefix(tag, "num:")
		if iv, err := strconv.ParseInt(numStr, 10, 64); err == nil {
			return bsonInt64("_id", iv), nil
		}
		fv, err := strconv.ParseFloat(numStr, 64)
		if err != nil {
			return bsonElem{}, errors.New("invalid numeric id")
		}
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(fv))
		return bsonElem{key: "_id", typ: 0x01, data: b[:]}, nil
	case strings.HasPrefix(tag, "bool:"):
		return bsonBool("_id", strings.TrimPrefix(tag, "bool:") == "true"), nil
	case tag == "null:":
		return bsonElem{key: "_id", typ: 0x0A}, nil
	default:
		return bsonElem{}, errors.New("unsupported _id type")
	}
}

func (m *mongoUI) splitShare(share string) (string, string, error) {
	db, coll, ok := strings.Cut(share, "/")
	if !ok || db == "" || coll == "" {
		return "", "", fmt.Errorf("invalid mongo collection share %q", share)
	}
	return db, coll, nil
}

func (m *mongoUI) List(ctx context.Context, share, rel string, offset, limit int) (uiListResult, error) {
	limit = clampPage(limit)
	db, coll, err := m.splitShare(share)
	if err != nil {
		return uiListResult{}, err
	}
	reply, err := m.sess.commandFirst(db, bsonStr("find", coll),
		bsonSubdoc("filter", bsonDoc()),
		bsonInt32("skip", int32(offset)),
		bsonInt32("limit", int32(limit)),
		bsonInt32("batchSize", int32(limit)),
		bsonBool("singleBatch", true),
		bsonSubdoc("sort", bsonDoc(bsonInt32("_id", 1))),
	)
	if err != nil {
		return uiListResult{}, err
	}
	if bsonNum(reply["ok"]) != 1 {
		return uiListResult{}, fmt.Errorf("mongodb find: %s", mongoErrorText(reply))
	}
	docs, _, _ := mongoCursorDocs(reply)
	entries := make([]uiEntry, 0, len(docs))
	for _, d := range docs {
		doc, ok := d.(map[string]any)
		if !ok {
			continue
		}
		idVal := doc["_id"]
		pretty := uiPrettyJSON(doc)
		entries = append(entries, uiEntry{Name: mongoIDDisplay(idVal), Path: mongoIDTag(idVal), Type: "doc", Size: int64(len(pretty)), Extra: "mongodb doc"})
	}
	total := -1
	if cnt, err := m.sess.commandFirst(db, bsonStr("count", coll), bsonSubdoc("query", bsonDoc())); err == nil && bsonNum(cnt["ok"]) == 1 {
		total = int(bsonNum(cnt["n"]))
	}
	next := -1
	if total >= 0 {
		if offset+len(entries) < total && len(entries) > 0 {
			next = offset + len(entries)
		}
	} else if len(entries) == limit {
		next = offset + len(entries)
	}
	return uiListResult{Entries: entries, Total: total, Next: next}, nil
}

func (m *mongoUI) Open(ctx context.Context, share, tag string) (uiContent, error) {
	db, coll, err := m.splitShare(share)
	if err != nil {
		return uiContent{}, err
	}
	idElem, err := mongoIDFilter(tag)
	if err != nil {
		return uiContent{}, err
	}
	reply, err := m.sess.commandFirst(db, bsonStr("find", coll),
		bsonSubdoc("filter", bsonDoc(idElem)),
		bsonInt32("limit", 1),
		bsonInt32("batchSize", 1),
		bsonBool("singleBatch", true),
	)
	if err != nil {
		return uiContent{}, err
	}
	if bsonNum(reply["ok"]) != 1 {
		return uiContent{}, fmt.Errorf("mongodb find: %s", mongoErrorText(reply))
	}
	docs, _, _ := mongoCursorDocs(reply)
	if len(docs) == 0 {
		return uiContent{}, errors.New("document not found")
	}
	doc, _ := docs[0].(map[string]any)
	return uiBytesReader(uiPrettyJSON(doc), "document.json", "application/json"), nil
}

// ---------------------------------------------------------------------------
// Redis
// ---------------------------------------------------------------------------

type redisUI struct {
	src  *uiSource
	conn *boundedConn
	rd   *bufio.Reader
	db   int
}

func (r *redisUI) Close() error {
	if r.conn != nil {
		r.conn.Close()
		r.conn = nil
	}
	return nil
}

func (r *redisUI) call(args ...string) (any, error) {
	if r.conn == nil {
		conn, err := dialBounded(context.Background(), r.src.Addr())
		if err != nil {
			return nil, err
		}
		r.conn = conn
		r.rd = bufio.NewReaderSize(conn, 64*1024)
		if r.src.Pass != "" {
			var auth []string
			if r.src.User != "" {
				auth = []string{"AUTH", r.src.User, r.src.Pass}
			} else {
				auth = []string{"AUTH", r.src.Pass}
			}
			if _, err := r.call(auth...); err != nil {
				r.Close()
				return nil, fmt.Errorf("redis auth: %w", err)
			}
		}
	}
	r.conn.SetDeadline(time.Now().Add(12 * time.Second))
	if err := writeRESP(r.conn, args...); err != nil {
		r.Close()
		return nil, err
	}
	v, err := readRESP(r.rd)
	if err != nil {
		if _, ok := err.(redisError); !ok {
			r.Close()
		}
		return nil, err
	}
	return v, nil
}

func (r *redisUI) selectDB(db int) error {
	if r.db == db && r.conn != nil {
		return nil
	}
	if _, err := r.call("SELECT", strconv.Itoa(db)); err != nil {
		return err
	}
	r.db = db
	return nil
}

func (r *redisUI) Shares(ctx context.Context) ([]uiShare, error) {
	infoReply, err := r.call("INFO")
	if err != nil {
		return nil, err
	}
	dbs := parseRedisKeyspace(respString(infoReply))
	if len(dbs) == 0 {
		dbs = []redisDB{{ID: 0}}
	}
	out := make([]uiShare, 0, len(dbs))
	for _, db := range dbs {
		id := "db" + strconv.Itoa(db.ID)
		out = append(out, uiShare{ID: id, Name: id, Kind: "database", Detail: fmt.Sprintf("keys=%d", db.Keys)})
	}
	return out, nil
}

func parseRedisDBShare(share string) int {
	db, err := strconv.Atoi(strings.TrimPrefix(share, "db"))
	if err != nil || db < 0 {
		return 0
	}
	return db
}

func (r *redisUI) List(ctx context.Context, share, rel string, offset, limit int) (uiListResult, error) {
	limit = clampPage(limit)
	if err := r.selectDB(parseRedisDBShare(share)); err != nil {
		return uiListResult{}, err
	}
	cursor := strconv.Itoa(offset)
	if offset < 0 {
		cursor = "0"
	}
	reply, err := r.call("SCAN", cursor, "COUNT", strconv.Itoa(limit))
	if err != nil {
		return uiListResult{}, err
	}
	arr, ok := reply.([]any)
	if !ok || len(arr) < 2 {
		return uiListResult{}, errors.New("unexpected Redis SCAN reply")
	}
	nextCursor := respString(arr[0])
	var entries []uiEntry
	if keys, ok := arr[1].([]any); ok {
		for _, k := range keys {
			key := respString(k)
			entries = append(entries, uiEntry{Name: key, Path: key, Type: "doc", Extra: "redis key"})
		}
	}
	next := -1
	if nextCursor != "0" {
		if n, err := strconv.Atoi(nextCursor); err == nil {
			next = n
		}
	}
	return uiListResult{Entries: entries, Total: -1, Next: next}, nil
}

func (r *redisUI) Open(ctx context.Context, share, key string) (uiContent, error) {
	if err := r.selectDB(parseRedisDBShare(share)); err != nil {
		return uiContent{}, err
	}
	typReply, err := r.call("TYPE", key)
	if err != nil {
		return uiContent{}, err
	}
	typ := respString(typReply)
	if typ == "none" {
		return uiContent{}, errors.New("key does not exist")
	}
	var value any
	switch typ {
	case "string":
		v, err := r.call("GET", key)
		if err != nil {
			return uiContent{}, err
		}
		value = v
	case "hash":
		v, err := r.call("HGETALL", key)
		if err != nil {
			return uiContent{}, err
		}
		m := map[string]any{}
		if arr, ok := v.([]any); ok {
			for i := 0; i+1 < len(arr); i += 2 {
				m[respString(arr[i])] = respString(arr[i+1])
			}
		}
		value = m
	case "list":
		v, err := r.call("LRANGE", key, "0", "-1")
		if err != nil {
			return uiContent{}, err
		}
		value = v
	case "set":
		v, err := r.call("SMEMBERS", key)
		if err != nil {
			return uiContent{}, err
		}
		value = v
	case "zset":
		v, err := r.call("ZRANGE", key, "0", "-1", "WITHSCORES")
		if err != nil {
			return uiContent{}, err
		}
		var items []map[string]any
		if arr, ok := v.([]any); ok {
			for i := 0; i+1 < len(arr); i += 2 {
				items = append(items, map[string]any{"member": respString(arr[i]), "score": respString(arr[i+1])})
			}
		}
		value = items
	case "stream":
		v, err := r.call("XRANGE", key, "-", "+", "COUNT", "1000")
		if err != nil {
			return uiContent{}, err
		}
		value = v
	default:
		value = fmt.Sprintf("(unsupported Redis type %s)", typ)
	}
	ttlReply, _ := r.call("TTL", key)
	doc := map[string]any{"key": key, "type": typ, "ttl_seconds": ttlReply, "value": value}
	name := sanitizeLocalName(key) + ".json"
	return uiBytesReader(uiPrettyJSON(doc), name, "application/json"), nil
}

// ---------------------------------------------------------------------------
// Memcached
// ---------------------------------------------------------------------------

type memcacheUI struct {
	src  *uiSource
	conn *boundedConn
	rd   *bufio.Reader
}

func (m *memcacheUI) Close() error {
	if m.conn != nil {
		m.conn.Close()
		m.conn = nil
	}
	return nil
}

func (m *memcacheUI) ensure() error {
	if m.conn != nil {
		return nil
	}
	conn, err := dialBounded(context.Background(), m.src.Addr())
	if err != nil {
		return err
	}
	m.conn = conn
	m.rd = bufio.NewReaderSize(conn, 64*1024)
	return nil
}

func (m *memcacheUI) line() (string, error) {
	m.conn.SetDeadline(time.Now().Add(15 * time.Second))
	line, err := m.rd.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (m *memcacheUI) cmd(s string) error {
	m.conn.SetDeadline(time.Now().Add(15 * time.Second))
	_, err := io.WriteString(m.conn, s+"\r\n")
	return err
}

func (m *memcacheUI) Shares(ctx context.Context) ([]uiShare, error) {
	if err := m.ensure(); err != nil {
		return nil, err
	}
	if err := m.cmd("version"); err != nil {
		return nil, err
	}
	line, err := m.line()
	if err != nil || !strings.HasPrefix(strings.ToUpper(line), "VERSION") {
		return nil, errors.New("not a memcached server")
	}
	return []uiShare{{ID: "keys", Name: "keys", Kind: "cache", Detail: strings.TrimSpace(line)}}, nil
}

func (m *memcacheUI) List(ctx context.Context, share, rel string, offset, limit int) (uiListResult, error) {
	if err := m.ensure(); err != nil {
		return uiListResult{}, err
	}
	var entries []uiEntry
	seen := map[string]struct{}{}
	addKey := func(rawKey string, extra string) {
		if len(entries) >= 50000 {
			return
		}
		key := decodeMemcachedKey(rawKey)
		if key == "" {
			return
		}
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		entries = append(entries, uiEntry{Name: key, Path: key, Type: "doc", Extra: strings.TrimSpace(extra)})
	}
	if err := m.cmd("lru_crawler metadump all"); err == nil {
		for {
			line, err := m.line()
			if err != nil || line == "END" || strings.HasPrefix(line, "ERROR") || strings.HasPrefix(line, "CLIENT_ERROR") {
				break
			}
			if !strings.HasPrefix(line, "key=") {
				continue
			}
			fields := strings.Fields(line)
			key := strings.TrimPrefix(fields[0], "key=")
			extra := ""
			for _, f := range fields[1:] {
				if strings.HasPrefix(f, "size=") || strings.HasPrefix(f, "exp=") {
					extra += f + " "
				}
			}
			addKey(key, strings.TrimSpace(extra))
		}
	}
	if len(entries) == 0 {
		// stats items / cachedump fallback
		_ = m.cmd("stats items")
		slabs := map[int]struct{}{}
		for {
			line, err := m.line()
			if err != nil || line == "END" {
				break
			}
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[0] == "STAT" {
				parts := strings.Split(fields[1], ":")
				if len(parts) == 3 && parts[0] == "items" {
					if slab, err := strconv.Atoi(parts[1]); err == nil {
						slabs[slab] = struct{}{}
					}
				}
			}
		}
		ids := make([]int, 0, len(slabs))
		for s := range slabs {
			ids = append(ids, s)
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
					if len(fields) >= 2 {
						extra := ""
						if idx := strings.Index(line, " ["); idx >= 0 {
							extra = strings.TrimSuffix(strings.TrimSpace(line[idx+1:]), "]")
						}
						addKey(fields[1], extra)
					}
				}
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return uiListResult{Entries: entries, Total: len(entries), Next: -1}, nil
}

func (m *memcacheUI) Open(ctx context.Context, share, key string) (uiContent, error) {
	if err := m.ensure(); err != nil {
		return uiContent{}, err
	}
	if err := m.cmd("get " + key); err != nil {
		return uiContent{}, err
	}
	line, err := m.line()
	if err != nil {
		return uiContent{}, err
	}
	if line == "END" {
		return uiContent{}, errors.New("memcached key not found/expired")
	}
	fields := strings.Fields(line)
	if len(fields) < 4 || fields[0] != "VALUE" {
		return uiContent{}, fmt.Errorf("unexpected memcached reply: %s", line)
	}
	n, err := strconv.Atoi(fields[3])
	if err != nil || n < 0 || n > 256*1024*1024 {
		return uiContent{}, errors.New("invalid memcached value size")
	}
	buf := make([]byte, n)
	m.conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(m.rd, buf); err != nil {
		return uiContent{}, err
	}
	// consume trailing \r\n and END
	m.line()
	m.line()
	ct := http.DetectContentType(buf)
	return uiBytesReader(buf, sanitizeLocalName(key), ct), nil
}
