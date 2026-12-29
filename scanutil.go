package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const probeTimeout = 5 * time.Second

func artifactURL(ep Endpoint, path string) string {
	if path == "" {
		return fmt.Sprintf("%s://%s", ep.Svc.Name, ep.Addr())
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return fmt.Sprintf("%s://%s%s", ep.Svc.Name, ep.Addr(), path)
}

// readLimited reads up to max bytes from r (used for banners/error tails).
func readLimited(r io.Reader, max int) string {
	buf := make([]byte, max)
	n, _ := io.ReadFull(r, buf)
	return string(buf[:n])
}

func firstLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

func truncateText(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

// boundedConn wraps net.Conn so the scanner's deferred cancel doesn't leave
// AfterFunc callbacks around permanently. Close is idempotent.
type boundedConn struct {
	net.Conn
	stop func() bool
}

func (b *boundedConn) Close() error {
	if b.stop != nil {
		b.stop()
	}
	return b.Conn.Close()
}

// dialBounded opens a TCP connection honoring ctx and a connect timeout.
// Closing the returned conn also detaches the cancellation callback.
func dialBounded(ctx context.Context, addr string) (*boundedConn, error) {
	d := net.Dialer{Timeout: probeTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	return &boundedConn{Conn: conn, stop: stop}, nil
}
