package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"time"
)

// ---------------------------------------------------------------------------
// Minimal BSON encoder/decoder (enough for MongoDB command/reply documents)
// ---------------------------------------------------------------------------

type bsonElem struct {
	key  string
	typ  byte
	data []byte
}

// bsonObjectID distinguishes BSON ObjectIds from ordinary strings when
// rendering documents in the web UI (JSON still sees a string).
type bsonObjectID string

func bsonCString(s string) []byte {
	b := make([]byte, 0, len(s)+1)
	b = append(b, s...)
	b = append(b, 0)
	return b
}

func bsonDoc(elems ...bsonElem) []byte {
	size := 4 + 1
	for _, e := range elems {
		size += 1 + len(e.key) + 1 + len(e.data)
	}
	out := make([]byte, 0, size)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(size))
	out = append(out, lenBuf[:]...)
	for _, e := range elems {
		out = append(out, e.typ)
		out = append(out, e.key...)
		out = append(out, 0)
		out = append(out, e.data...)
	}
	out = append(out, 0)
	return out
}

func bsonInt32(key string, v int32) bsonElem {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(v))
	return bsonElem{key: key, typ: 0x10, data: b}
}

func bsonInt64(key string, v int64) bsonElem {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(v))
	return bsonElem{key: key, typ: 0x12, data: b}
}

func bsonBool(key string, v bool) bsonElem {
	b := byte(0)
	if v {
		b = 1
	}
	return bsonElem{key: key, typ: 0x08, data: []byte{b}}
}

func bsonStr(key, v string) bsonElem {
	b := make([]byte, 4, 5+len(v))
	binary.LittleEndian.PutUint32(b, uint32(len(v)+1))
	b = append(b, v...)
	b = append(b, 0)
	return bsonElem{key: key, typ: 0x02, data: b}
}

func bsonSubdoc(key string, doc []byte) bsonElem {
	return bsonElem{key: key, typ: 0x03, data: doc}
}

func decodeBSONDoc(b []byte) (map[string]any, error) {
	if len(b) < 5 {
		return nil, errors.New("short BSON document")
	}
	size := int(int32(binary.LittleEndian.Uint32(b[:4])))
	if size < 5 || size > len(b) {
		return nil, errors.New("invalid BSON document size")
	}
	doc := make(map[string]any)
	pos := 4
	end := size - 1
	for pos < end {
		typ := b[pos]
		pos++
		keyEnd := pos
		for keyEnd < end && b[keyEnd] != 0 {
			keyEnd++
		}
		if keyEnd >= end {
			return nil, errors.New("unterminated BSON key")
		}
		key := string(b[pos:keyEnd])
		pos = keyEnd + 1
		val, next, err := decodeBSONValue(typ, b, pos, end)
		if err != nil {
			return nil, err
		}
		doc[key] = val
		pos = next
	}
	return doc, nil
}

func decodeBSONValue(typ byte, b []byte, pos, end int) (any, int, error) {
	need := func(n int) error {
		if pos+n > end {
			return errors.New("truncated BSON value")
		}
		return nil
	}
	readCString := func() (string, error) {
		start := pos
		for pos < end && b[pos] != 0 {
			pos++
		}
		if pos >= end {
			return "", errors.New("unterminated BSON cstring")
		}
		s := string(b[start:pos])
		pos++
		return s, nil
	}
	switch typ {
	case 0x01: // double
		if err := need(8); err != nil {
			return nil, pos, err
		}
		v := math.Float64frombits(binary.LittleEndian.Uint64(b[pos : pos+8]))
		return v, pos + 8, nil
	case 0x02, 0x0D, 0x0E: // string, JS code, symbol
		if err := need(4); err != nil {
			return nil, pos, err
		}
		n := int(int32(binary.LittleEndian.Uint32(b[pos : pos+4])))
		pos += 4
		if n < 1 || pos+n > end {
			return nil, pos, errors.New("bad BSON string length")
		}
		s := string(b[pos : pos+n-1])
		return s, pos + n, nil
	case 0x03: // embedded document
		if pos+4 > end {
			return nil, pos, errors.New("truncated BSON subdoc")
		}
		n := int(int32(binary.LittleEndian.Uint32(b[pos : pos+4])))
		if n < 5 || pos+n > end {
			return nil, pos, errors.New("bad BSON subdoc length")
		}
		sub, err := decodeBSONDoc(b[pos : pos+n])
		if err != nil {
			return nil, pos, err
		}
		return sub, pos + n, nil
	case 0x04: // array
		if pos+4 > end {
			return nil, pos, errors.New("truncated BSON array")
		}
		n := int(int32(binary.LittleEndian.Uint32(b[pos : pos+4])))
		if n < 5 || pos+n > end {
			return nil, pos, errors.New("bad BSON array length")
		}
		sub, err := decodeBSONDoc(b[pos : pos+n])
		if err != nil {
			return nil, pos, err
		}
		arr := make([]any, 0, len(sub))
		for i := 0; i < len(sub); i++ {
			arr = append(arr, sub[fmt.Sprint(i)])
		}
		return arr, pos + n, nil
	case 0x05: // binary
		if err := need(5); err != nil {
			return nil, pos, err
		}
		n := int(int32(binary.LittleEndian.Uint32(b[pos : pos+4])))
		pos += 5
		if n < 0 || pos+n > end {
			return nil, pos, errors.New("bad BSON binary length")
		}
		copied := append([]byte(nil), b[pos:pos+n]...)
		return copied, pos + n, nil
	case 0x06, 0x0A: // undefined, null
		return nil, pos, nil
	case 0x07: // ObjectId
		if err := need(12); err != nil {
			return nil, pos, err
		}
		s := hex.EncodeToString(b[pos : pos+12])
		return bsonObjectID(s), pos + 12, nil
	case 0x08: // bool
		if err := need(1); err != nil {
			return nil, pos, err
		}
		v := b[pos] != 0
		return v, pos + 1, nil
	case 0x09, 0x11, 0x12: // datetime, timestamp, int64
		if err := need(8); err != nil {
			return nil, pos, err
		}
		v := int64(binary.LittleEndian.Uint64(b[pos : pos+8]))
		return v, pos + 8, nil
	case 0x0B: // regex
		pattern, err := readCString()
		if err != nil {
			return nil, pos, err
		}
		options, err := readCString()
		if err != nil {
			return nil, pos, err
		}
		return pattern + "/" + options, pos, nil
	case 0x0F: // code with scope
		if err := need(4); err != nil {
			return nil, pos, err
		}
		n := int(int32(binary.LittleEndian.Uint32(b[pos : pos+4])))
		if n < 4 || pos+n > end {
			return nil, pos, errors.New("bad BSON code_w_s length")
		}
		return string(b[pos+4 : pos+n]), pos + n, nil
	case 0x10: // int32
		if err := need(4); err != nil {
			return nil, pos, err
		}
		v := int32(binary.LittleEndian.Uint32(b[pos : pos+4]))
		return v, pos + 4, nil
	case 0x13: // decimal128 (not needed; skip)
		if err := need(16); err != nil {
			return nil, pos, err
		}
		return nil, pos + 16, nil
	case 0xFF, 0x7F: // min/max key
		return nil, pos, nil
	default:
		return nil, pos, fmt.Errorf("unsupported BSON type 0x%02x", typ)
	}
}

func bsonNum(v any) float64 {
	switch x := v.(type) {
	case int32:
		return float64(x)
	case int64:
		return float64(x)
	case float64:
		return x
	}
	return 0
}

func bsonInt64Val(v any) int64 {
	switch x := v.(type) {
	case int32:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	}
	return 0
}

// ---------------------------------------------------------------------------
// MongoDB wire protocol (OP_MSG with legacy OP_QUERY fallback)
// ---------------------------------------------------------------------------

type mongoSession struct {
	conn   *boundedConn
	legacy bool
	reqID  int32
}

func readMongoMessage(conn net.Conn) (int32, []byte, error) {
	header := make([]byte, 16)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, nil, err
	}
	length := int(int32(binary.LittleEndian.Uint32(header[0:4])))
	opcode := int32(binary.LittleEndian.Uint32(header[12:16]))
	if length < 16 || length > 64*1024*1024 {
		return 0, nil, fmt.Errorf("invalid MongoDB message length %d", length)
	}
	body := make([]byte, length-16)
	if _, err := io.ReadFull(conn, body); err != nil {
		return 0, nil, err
	}
	return opcode, body, nil
}

func (m *mongoSession) command(db, name string, extra ...bsonElem) (map[string]any, error) {
	return m.commandFirst(db, bsonInt32(name, 1), extra...)
}

// commandFirst runs a command whose first BSON element is supplied explicitly
// (e.g. find:<collection string>).
func (m *mongoSession) commandFirst(db string, first bsonElem, extra ...bsonElem) (map[string]any, error) {
	m.reqID++
	elems := []bsonElem{first}
	elems = append(elems, extra...)
	elems = append(elems, bsonStr("$db", db))
	doc := bsonDoc(elems...)

	m.conn.SetDeadline(time.Now().Add(8 * time.Second))
	var req []byte
	if m.legacy {
		namespace := db + ".$cmd"
		header := make([]byte, 16)
		binary.LittleEndian.PutUint32(header[0:4], uint32(16+4+len(namespace)+1+4+4+len(doc)))
		binary.LittleEndian.PutUint32(header[4:8], uint32(m.reqID))
		binary.LittleEndian.PutUint32(header[12:16], 2004) // OP_QUERY
		req = append(req, header...)
		flags := make([]byte, 4)
		req = append(req, flags...)
		req = append(req, namespace...)
		req = append(req, 0)
		nums := make([]byte, 8)
		binary.LittleEndian.PutUint32(nums[4:8], uint32(0xFFFFFFFF)) // numberToReturn -1
		req = append(req, nums...)
		req = append(req, doc...)
	} else {
		header := make([]byte, 16)
		binary.LittleEndian.PutUint32(header[0:4], uint32(16+4+1+len(doc)))
		binary.LittleEndian.PutUint32(header[4:8], uint32(m.reqID))
		binary.LittleEndian.PutUint32(header[12:16], 2013) // OP_MSG
		req = append(req, header...)
		flags := make([]byte, 4)
		req = append(req, flags...)
		req = append(req, 0) // section kind 0
		req = append(req, doc...)
	}
	if _, err := m.conn.Write(req); err != nil {
		return nil, err
	}

	opcode, body, err := readMongoMessage(m.conn)
	if err != nil {
		return nil, err
	}
	switch opcode {
	case 2013: // OP_MSG
		if len(body) < 5 {
			return nil, errors.New("short OP_MSG reply")
		}
		pos := 4 // flagBits
		for pos < len(body) {
			kind := body[pos]
			pos++
			if kind == 0 {
				if pos+4 > len(body) {
					return nil, errors.New("short OP_MSG section")
				}
				n := int(int32(binary.LittleEndian.Uint32(body[pos : pos+4])))
				if n < 5 || pos+n > len(body) {
					return nil, errors.New("bad OP_MSG document length")
				}
				return decodeBSONDoc(body[pos : pos+n])
			}
			if kind == 1 {
				if pos+4 > len(body) {
					return nil, errors.New("short OP_MSG kind1 section")
				}
				n := int(int32(binary.LittleEndian.Uint32(body[pos : pos+4])))
				if n < 4 || pos+n > len(body) {
					return nil, errors.New("bad OP_MSG kind1 length")
				}
				pos += n
				continue
			}
			return nil, fmt.Errorf("unknown OP_MSG section kind %d", kind)
		}
		return nil, errors.New("OP_MSG reply had no body")
	case 1: // legacy OP_REPLY
		if len(body) < 20+5 {
			return nil, errors.New("short OP_REPLY")
		}
		return decodeBSONDoc(body[20:])
	case 2012:
		return nil, errors.New("OP_COMPRESSED reply not negotiated")
	default:
		return nil, fmt.Errorf("unexpected MongoDB opcode %d", opcode)
	}
}

func newMongoSession(ctx context.Context, addr string) (*mongoSession, error) {
	conn, err := dialBounded(ctx, addr)
	if err != nil {
		return nil, err
	}
	s := &mongoSession{conn: conn}
	hello, err := s.command("admin", "isMaster")
	if err == nil && bsonNum(hello["ok"]) == 1 && (hello["ismaster"] != nil || hello["isWritablePrimary"] != nil) {
		return s, nil
	}
	conn.Close()

	// Older servers (pre-3.6) speak OP_QUERY instead of OP_MSG.
	conn2, err := dialBounded(ctx, addr)
	if err != nil {
		return nil, err
	}
	legacy := &mongoSession{conn: conn2, legacy: true}
	hello, err = legacy.command("admin", "isMaster")
	if err != nil || bsonNum(hello["ok"]) != 1 {
		conn2.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("not a MongoDB isMaster reply")
	}
	return legacy, nil
}

func (m *mongoSession) close() { m.conn.Close() }

func mongoErrorText(reply map[string]any) string {
	for _, k := range []string{"errmsg", "codeName"} {
		if s, ok := reply[k].(string); ok && s != "" {
			return s
		}
	}
	if c := bsonNum(reply["code"]); c != 0 {
		return fmt.Sprintf("code %.0f", c)
	}
	return "error"
}

func mongoCursorDocs(reply map[string]any) ([]any, int64, bool) {
	cursor, ok := reply["cursor"].(map[string]any)
	if !ok {
		return nil, 0, false
	}
	id := bsonInt64Val(cursor["id"])
	if batch, ok := cursor["firstBatch"].([]any); ok {
		return batch, id, true
	}
	if batch, ok := cursor["nextBatch"].([]any); ok {
		return batch, id, true
	}
	return nil, id, true
}

func scanMongoDB(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	sess, err := newMongoSession(ctx, ep.Addr())
	if err != nil {
		return
	}
	defer sess.close()

	hello, err := sess.command("admin", "isMaster")
	if err != nil || bsonNum(hello["ok"]) != 1 {
		return
	}
	wire := bsonNum(hello["maxWireVersion"])
	version := ""
	if v, ok := hello["version"].(string); ok {
		version = v
	}
	authReply, err := sess.command("admin", "listDatabases", bsonBool("nameOnly", true))
	if err != nil {
		return
	}
	if bsonNum(authReply["ok"]) != 1 {
		em.Emit(artifactURL(ep, "/ [auth required: "+mongoErrorText(authReply)+"]"))
		return
	}
	rawDBs, _ := authReply["databases"].([]any)
	var dbs []string
	for _, item := range rawDBs {
		doc, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if name, ok := doc["name"].(string); ok && name != "" {
			dbs = append(dbs, name)
		}
	}
	summary := fmt.Sprintf("mongo maxWireVersion=%.0f", wire)
	if version != "" {
		summary += " version=" + version
	}
	if hello["setName"] != nil {
		summary += fmt.Sprintf(" replicaSet=%v", hello["setName"])
	}
	summary += fmt.Sprintf(" databases=%d", len(dbs))
	if !em.Emit(artifactURL(ep, "/ ["+summary+"]")) {
		return
	}

	for _, db := range dbs {
		dbPath := "/" + sanitizeArtifact(db)
		if !em.Emit(artifactURL(ep, dbPath)) {
			return
		}
		reply, err := sess.command(db, "listCollections", bsonBool("nameOnly", true), bsonSubdoc("cursor", bsonDoc(bsonInt32("batchSize", 1000))))
		if err != nil {
			continue
		}
		if bsonNum(reply["ok"]) != 1 {
			continue
		}
		batch, cursorID, _ := mongoCursorDocs(reply)
		emitCollections := func(items []any) bool {
			for _, item := range items {
				doc, ok := item.(map[string]any)
				if !ok {
					continue
				}
				name, _ := doc["name"].(string)
				if name == "" {
					continue
				}
				ctype, _ := doc["type"].(string)
				path := dbPath + "/" + sanitizeArtifact(name)
				if ctype != "" {
					path += " (" + ctype + ")"
				}
				if !em.Emit(artifactURL(ep, path)) {
					return false
				}
			}
			return true
		}
		if !emitCollections(batch) {
			return
		}
		for cursorID != 0 {
			more, err := sess.command(db, "getMore", bsonInt64("getMore", cursorID), bsonStr("collection", "$cmd.listCollections"))
			if err != nil || bsonNum(more["ok"]) != 1 {
				break
			}
			var next []any
			next, cursorID, _ = mongoCursorDocs(more)
			if !emitCollections(next) {
				return
			}
		}
	}
}
