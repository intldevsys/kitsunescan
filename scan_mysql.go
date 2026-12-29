package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	mysqlClientLongPassword     = 0x00000001
	mysqlClientLongFlag         = 0x00000004
	mysqlClientProtocol41       = 0x00000200
	mysqlClientTransactions     = 0x00002000
	mysqlClientSecureConnection = 0x00008000
	mysqlClientMultiResults     = 0x00020000
	mysqlClientPluginAuth       = 0x00080000
)

type mysqlWire struct {
	conn net.Conn
	rd   *bufio.Reader
}

func (m *mysqlWire) readPacket() (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(m.rd, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n < 0 || n > 64*1024*1024 {
		return 0, nil, fmt.Errorf("invalid MySQL packet length %d", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(m.rd, payload); err != nil {
		return 0, nil, err
	}
	return hdr[3], payload, nil
}

func (m *mysqlWire) writePacket(seq byte, payload []byte) error {
	n := len(payload)
	buf := make([]byte, 4+n)
	buf[0] = byte(n)
	buf[1] = byte(n >> 8)
	buf[2] = byte(n >> 16)
	buf[3] = seq
	copy(buf[4:], payload)
	_, err := m.conn.Write(buf)
	return err
}

func readLenEncInt(b []byte, pos int) (uint64, int, bool) {
	if pos >= len(b) {
		return 0, pos, false
	}
	first := b[pos]
	switch {
	case first < 0xfb:
		return uint64(first), pos + 1, true
	case first == 0xfc:
		if pos+3 > len(b) {
			return 0, pos, false
		}
		return uint64(binary.LittleEndian.Uint16(b[pos+1 : pos+3])), pos + 3, true
	case first == 0xfd:
		if pos+4 > len(b) {
			return 0, pos, false
		}
		return uint64(b[pos+1]) | uint64(b[pos+2])<<8 | uint64(b[pos+3])<<16, pos + 4, true
	case first == 0xfe:
		if pos+9 > len(b) {
			return 0, pos, false
		}
		return binary.LittleEndian.Uint64(b[pos+1 : pos+9]), pos + 9, true
	default:
		return 0, pos, false
	}
}

func readLenEncString(b []byte, pos int) (string, int, bool) {
	if pos < len(b) && b[pos] == 0xfb {
		return "", pos + 1, true // NULL
	}
	n, next, ok := readLenEncInt(b, pos)
	if !ok || next+int(n) > len(b) {
		return "", pos, false
	}
	return string(b[next : next+int(n)]), next + int(n), true
}

func mysqlErrMessage(payload []byte) string {
	if len(payload) < 3 {
		return "error"
	}
	msg := payload[3:]
	if len(msg) > 1 && msg[0] == '#' {
		msg = msg[6:]
	}
	return truncateText(string(msg), 140)
}

type mysqlHandshake struct {
	version    string
	caps       uint32
	pluginName string
	raw        []byte
}

func parseMySQLHandshake(payload []byte) (*mysqlHandshake, error) {
	if len(payload) < 1 || payload[0] == 0xff {
		return nil, errors.New("not a MySQL handshake")
	}
	if payload[0] < 9 {
		return nil, fmt.Errorf("unsupported MySQL protocol version %d", payload[0])
	}
	pos := 1
	end := len(payload)
	for pos < end && payload[pos] != 0 {
		pos++
	}
	if pos >= end {
		return nil, errors.New("short handshake version")
	}
	h := &mysqlHandshake{version: string(payload[1:pos]), raw: payload}
	pos++ // NUL
	if pos+4+8+1+2 > end {
		return h, nil
	}
	pos += 4 // connection id
	pos += 8 // auth-plugin-data-part-1
	pos++    // filler
	capLow := uint32(binary.LittleEndian.Uint16(payload[pos : pos+2]))
	pos += 2
	if pos >= end {
		h.caps = capLow
		return h, nil
	}
	pos++ // charset
	if pos+2 > end {
		h.caps = capLow
		return h, nil
	}
	pos += 2 // status flags
	if pos+2 > end {
		h.caps = capLow
		return h, nil
	}
	capHigh := uint32(binary.LittleEndian.Uint16(payload[pos : pos+2]))
	pos += 2
	h.caps = capLow | capHigh<<16
	authPluginDataLen := byte(0)
	if pos < end {
		authPluginDataLen = payload[pos]
		pos++
	}
	pos += 10 // reserved
	if h.caps&mysqlClientSecureConnection != 0 {
		part2 := 13
		if int(authPluginDataLen) > 8 && int(authPluginDataLen)-8 > part2 {
			part2 = int(authPluginDataLen) - 8
		}
		if pos+part2 > end {
			part2 = end - pos
		}
		if part2 > 0 {
			pos += part2
		}
	}
	if h.caps&mysqlClientPluginAuth != 0 && pos < end {
		rest := payload[pos:]
		if idx := strings.IndexByte(string(rest), 0); idx >= 0 {
			h.pluginName = string(rest[:idx])
		} else {
			h.pluginName = string(rest)
		}
	}
	return h, nil
}

func mysqlPacketIsEOF(payload []byte) bool {
	return len(payload) > 0 && payload[0] == 0xfe && len(payload) < 9
}

func mysqlQueryRows(m *mysqlWire, query string) ([]string, error) {
	m.conn.SetDeadline(time.Now().Add(10 * time.Second))
	payload := append([]byte{0x03}, []byte(query)...)
	if err := m.writePacket(0, payload); err != nil {
		return nil, err
	}
	_, resp, err := m.readPacket()
	if err != nil {
		return nil, err
	}
	if len(resp) == 0 {
		return nil, errors.New("empty query reply")
	}
	if resp[0] == 0xff {
		return nil, errors.New(mysqlErrMessage(resp))
	}
	if resp[0] == 0x00 || mysqlPacketIsEOF(resp) {
		return nil, nil
	}
	colCount, _, ok := readLenEncInt(resp, 0)
	if !ok {
		return nil, errors.New("bad column count")
	}
	for i := uint64(0); i < colCount; i++ {
		if _, _, err := m.readPacket(); err != nil {
			return nil, err
		}
	}
	// EOF after column definitions (we never negotiate CLIENT_DEPRECATE_EOF).
	if _, pkt, err := m.readPacket(); err != nil {
		return nil, err
	} else if !mysqlPacketIsEOF(pkt) && !(len(pkt) > 0 && pkt[0] == 0x00) {
		if len(pkt) > 0 && pkt[0] == 0xff {
			return nil, errors.New(mysqlErrMessage(pkt))
		}
	}
	var rows []string
	for {
		_, pkt, err := m.readPacket()
		if err != nil {
			return rows, err
		}
		if len(pkt) == 0 {
			continue
		}
		if pkt[0] == 0xff {
			return rows, errors.New(mysqlErrMessage(pkt))
		}
		if mysqlPacketIsEOF(pkt) {
			return rows, nil
		}
		val, _, ok := readLenEncString(pkt, 0)
		if ok {
			rows = append(rows, val)
		}
	}
}

func mysqlBuildAuthResponse(h *mysqlHandshake) []byte {
	flags := uint32(mysqlClientLongPassword | mysqlClientLongFlag | mysqlClientProtocol41 | mysqlClientTransactions | mysqlClientSecureConnection | mysqlClientMultiResults)
	plugin := h.pluginName
	if plugin == "" {
		plugin = "mysql_native_password"
	}
	if h.caps&mysqlClientPluginAuth != 0 {
		flags |= mysqlClientPluginAuth
	}
	var b []byte
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], flags)
	b = append(b, tmp[:]...)
	binary.LittleEndian.PutUint32(tmp[:], 0x01000000) // max packet size
	b = append(b, tmp[:]...)
	b = append(b, 45) // utf8mb4_general_ci
	b = append(b, make([]byte, 23)...)
	b = append(b, "root"...)
	b = append(b, 0)
	b = append(b, 0) // empty auth response (zero-length native/caching_sha2 response)
	if flags&mysqlClientPluginAuth != 0 {
		b = append(b, plugin...)
		b = append(b, 0)
	}
	return b
}

func scanMySQL(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	conn, err := dialBounded(ctx, ep.Addr())
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	m := &mysqlWire{conn: conn, rd: bufio.NewReaderSize(conn, 32*1024)}

	seq, payload, err := m.readPacket()
	if err != nil {
		return
	}
	hs, err := parseMySQLHandshake(payload)
	if err != nil {
		return
	}

	// Try the classic "root with no password" account.
	if err := m.writePacket(seq+1, mysqlBuildAuthResponse(hs)); err != nil {
		em.Emit(artifactURL(ep, "/ [version="+hs.version+" auth=unknown]"))
		return
	}
	authed := false
	for attempt := 0; attempt < 5; attempt++ {
		rseq, reply, err := m.readPacket()
		if err != nil || len(reply) == 0 {
			break
		}
		switch reply[0] {
		case 0x00:
			authed = true
		case 0xff:
			em.Emit(artifactURL(ep, "/ [version="+hs.version+" auth=required root denied: "+mysqlErrMessage(reply)+"]"))
			return
		case 0xfe: // AuthSwitchRequest: reply with empty password for the requested plugin
			if len(reply) == 1 {
				if err := m.writePacket(rseq+1, nil); err != nil {
					break
				}
				continue
			}
			if err := m.writePacket(rseq+1, nil); err != nil {
				break
			}
			continue
		case 0x01: // AuthMoreData (caching_sha2 fast-auth success 0x03)
			if len(reply) >= 2 && reply[1] == 0x03 {
				continue // next packet should be OK
			}
			em.Emit(artifactURL(ep, "/ [version="+hs.version+" auth=required root cache-miss]"))
			return
		default:
			em.Emit(artifactURL(ep, "/ [version="+hs.version+" auth=unknown]"))
			return
		}
		if authed {
			break
		}
	}
	if !authed {
		em.Emit(artifactURL(ep, "/ [version="+hs.version+" auth=unknown]"))
		return
	}

	if !em.Emit(artifactURL(ep, "/ [version="+hs.version+" root:empty-password]")) {
		return
	}
	dbs, err := mysqlQueryRows(m, "SHOW DATABASES")
	if err != nil {
		return
	}
	for _, db := range dbs {
		if db == "" {
			continue
		}
		if !em.Emit(artifactURL(ep, "/db/"+sanitizeArtifact(db))) {
			return
		}
	}
}
