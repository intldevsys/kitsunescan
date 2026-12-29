package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// VNC / RFB (5900): fingerprint version + auth types, read desktop name if None
// ---------------------------------------------------------------------------

func vncAuthNames(types []byte) []string {
	names := make([]string, 0, len(types))
	for _, t := range types {
		switch t {
		case 0:
			names = append(names, "invalid")
		case 1:
			names = append(names, "None")
		case 2:
			names = append(names, "VNC-Auth")
		case 16:
			names = append(names, "Tight")
		case 18:
			names = append(names, "TLS")
		case 19:
			names = append(names, "VeNCrypt")
		case 20:
			names = append(names, "SASL")
		default:
			names = append(names, strconv.Itoa(int(t)))
		}
	}
	return names
}

func scanVNC(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	conn, err := dialBounded(ctx, ep.Addr())
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))

	banner := make([]byte, 12)
	if _, err := io.ReadFull(conn, banner); err != nil {
		return
	}
	version := string(banner)
	if !strings.HasPrefix(version, "RFB ") {
		return
	}
	version = strings.TrimSpace(version)
	proto := version
	if strings.HasPrefix(version, "RFB 003.008") || strings.HasPrefix(version, "RFB 003.007") || strings.HasPrefix(version, "RFB 004.") {
		// Negotiate 3.8 for every 3.7+ server.
		proto = "RFB 003.008\n"
	} else if version == "RFB 003.003" || version == "RFB 003.005" {
		proto = "RFB 003.003\n"
	} else {
		proto = version + "\n"
	}
	if _, err := io.WriteString(conn, proto); err != nil {
		return
	}

	var secTypes []byte
	if proto == "RFB 003.003\n" {
		var v [4]byte
		if _, err := io.ReadFull(conn, v[:]); err != nil {
			return
		}
		secTypes = []byte{byte(binary.BigEndian.Uint32(v[:]))}
	} else {
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return
		}
		if n[0] == 0 {
			var l [4]byte
			if _, err := io.ReadFull(conn, l[:]); err == nil {
				reasonLen := int(binary.BigEndian.Uint32(l[:]))
				if reasonLen > 0 && reasonLen < 4096 {
					reason := make([]byte, reasonLen)
					io.ReadFull(conn, reason)
					em.Emit(artifactURL(ep, "/ ["+version+" refused: "+truncateText(string(reason), 80)+"]"))
				}
			}
			return
		}
		secTypes = make([]byte, int(n[0]))
		if _, err := io.ReadFull(conn, secTypes); err != nil {
			return
		}
	}

	noAuth := false
	for _, t := range secTypes {
		if t == 1 {
			noAuth = true
			break
		}
	}
	names := strings.Join(vncAuthNames(secTypes), ",")
	if !noAuth {
		em.Emit(artifactURL(ep, fmt.Sprintf("/ [%s auth=%s]", version, names)))
		return
	}

	// Select security type None (1), send ClientInit(shared=1), read ServerInit.
	if _, err := conn.Write([]byte{1}); err != nil {
		em.Emit(artifactURL(ep, fmt.Sprintf("/ [%s no-auth auth=%s]", version, names)))
		return
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		em.Emit(artifactURL(ep, fmt.Sprintf("/ [%s no-auth auth=%s]", version, names)))
		return
	}
	head := make([]byte, 24)
	if _, err := io.ReadFull(conn, head); err != nil {
		em.Emit(artifactURL(ep, fmt.Sprintf("/ [%s no-auth auth=%s (ServerInit unavailable)]", version, names)))
		return
	}
	width := binary.BigEndian.Uint16(head[0:2])
	height := binary.BigEndian.Uint16(head[2:4])
	nameLen := int(binary.BigEndian.Uint32(head[20:24]))
	desktop := ""
	if nameLen > 0 && nameLen <= 4096 {
		nameBuf := make([]byte, nameLen)
		if _, err := io.ReadFull(conn, nameBuf); err == nil {
			desktop = string(nameBuf)
		}
	}
	artifact := fmt.Sprintf("/ [%s no-auth %dx%d", version, width, height)
	if desktop != "" {
		artifact += fmt.Sprintf(" desktop=%q", truncateText(desktop, 80))
	}
	artifact += " auth=" + names + "]"
	em.Emit(artifactURL(ep, artifact))
}

// ---------------------------------------------------------------------------
// Apache ZooKeeper four-letter words (2181)
// ---------------------------------------------------------------------------

func zkFourLetter(ctx context.Context, addr, word string, max int) string {
	conn, err := dialBounded(ctx, addr)
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(conn, word+"\n"); err != nil {
		return ""
	}
	data, _ := io.ReadAll(io.LimitReader(conn, int64(max)))
	return strings.TrimSpace(string(data))
}

func zkField(text, name string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, name+":") {
			return strings.TrimSpace(strings.TrimPrefix(line, name+":"))
		}
	}
	return ""
}

func scanZooKeeper(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	// srvr: Version, Latency, Connections, Mode, Zxid
	srvr := zkFourLetter(ctx, ep.Addr(), "srvr", 16*1024)
	if srvr != "" && (strings.Contains(srvr, "Zookeeper version") || strings.Contains(srvr, "Mode:")) {
		summary := "open"
		if v := zkField(srvr, "Zookeeper version"); v != "" {
			summary += " version=" + truncateText(v, 60)
		}
		if v := zkField(srvr, "Mode"); v != "" {
			summary += " mode=" + v
		}
		if v := zkField(srvr, "Connections"); v != "" {
			summary += " connections=" + v
		}
		em.Emit(artifactURL(ep, "/ ["+summary+"]"))
		return
	}
	// envi: properties incl. zookeeper.version
	envi := zkFourLetter(ctx, ep.Addr(), "envi", 64*1024)
	if envi != "" && !strings.Contains(strings.ToLower(envi), "whitelist") && !strings.Contains(strings.ToLower(envi), "not executed") {
		ver := ""
		for _, line := range strings.Split(envi, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "zookeeper.version=") {
				ver = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "zookeeper.version="))
				break
			}
		}
		if ver != "" || strings.Contains(envi, "zookeeper.") {
			summary := "open"
			if ver != "" {
				summary += " version=" + truncateText(ver, 60)
			}
			em.Emit(artifactURL(ep, "/ ["+summary+"]"))
			return
		}
	}
	// ruok is the cheapest liveness command and is commonly whitelisted.
	if ruok := zkFourLetter(ctx, ep.Addr(), "ruok", 256); strings.Contains(ruok, "imok") {
		em.Emit(artifactURL(ep, "/ [open ruok=imok]"))
	}
}
