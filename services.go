package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Endpoint is one (IP, protocol, port) to probe. Svc chooses the protocol
// handler. FTP on TCP/21 keeps the historical bare-IP ledgers and ips.txt
// lines; every other endpoint is addressed as "ip:port" (plus "/udp" for UDP).
type Endpoint struct {
	IP    string
	Port  int
	Proto string
	Svc   *serviceDef
}

func (e Endpoint) Addr() string {
	return net.JoinHostPort(e.IP, strconv.Itoa(e.Port))
}

func (e Endpoint) ID() string {
	return e.Proto + "/" + strconv.Itoa(e.Port)
}

func (e Endpoint) LedgerKey() string {
	return ledgerKey(e.IP, e.Proto, e.Port)
}

func (e Endpoint) FileLine(explicit bool) string {
	if !explicit {
		return e.IP
	}
	hostPort := net.JoinHostPort(e.IP, strconv.Itoa(e.Port))
	if e.Proto == "udp" {
		return hostPort + "/udp"
	}
	return hostPort
}

func ledgerKey(ip, proto string, port int) string {
	canon := canonicalIP(ip)
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto == "" {
		proto = "tcp"
	}
	// Preserve the original FTP/21 ledger format (bare IPs).
	if proto == "tcp" && port == ftpPort {
		return canon
	}
	hostPort := net.JoinHostPort(canon, strconv.Itoa(port))
	if proto == "udp" {
		return hostPort + "/udp"
	}
	return hostPort
}

// ledgerKeyHost extracts the host portion from a ledger key. Plain IPs, CIDRs
// and "ip:port[/udp]" keys are all understood by the callers that need it.
func ledgerKeyHost(key string) string {
	s := strings.TrimSuffix(strings.TrimSpace(key), "/udp")
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}

// canonicalLedgerKey normalizes a line that may be a plain IP or endpoint key.
// It returns ("", false) for CIDRs and unparseable input.
func canonicalLedgerKey(line string) (string, bool) {
	s := strings.TrimSpace(line)
	if s == "" {
		return "", false
	}
	proto := "tcp"
	if strings.HasSuffix(s, "/udp") {
		proto = "udp"
		s = strings.TrimSuffix(s, "/udp")
	}
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		if net.ParseIP(host) == nil {
			return "", false
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", false
		}
		return ledgerKey(host, proto, port), true
	}
	if net.ParseIP(s) != nil && proto == "tcp" {
		return canonicalIP(s), true
	}
	return "", false
}

type serviceDef struct {
	Name    string
	Aliases []string
	Port    int
	Proto   string // tcp or udp
	Scan    func(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter)
}

// serviceDefs is the catalog. Keep FTP first so bare lines in old ips.txt files
// still mean FTP whenever FTP is among several selected services.
var serviceDefs = []*serviceDef{
	{Name: "ftp", Port: 21, Proto: "tcp", Scan: scanFTPService},
	{Name: "redis", Port: 6379, Proto: "tcp", Scan: scanRedis},
	{Name: "memcached", Aliases: []string{"memcache", "mc"}, Port: 11211, Proto: "tcp", Scan: scanMemcached},
	{Name: "mongodb", Aliases: []string{"mongo"}, Port: 27017, Proto: "tcp", Scan: scanMongoDB},
	{Name: "elasticsearch", Aliases: []string{"elastic", "es"}, Port: 9200, Proto: "tcp", Scan: scanElasticsearch},
	{Name: "couchdb", Aliases: []string{"couch"}, Port: 5984, Proto: "tcp", Scan: scanCouchDB},
	{Name: "docker", Port: 2375, Proto: "tcp", Scan: scanDocker},
	{Name: "smb", Aliases: []string{"samba"}, Port: 445, Proto: "tcp", Scan: scanSMB},
	{Name: "rsync", Port: 873, Proto: "tcp", Scan: scanRsync},
	{Name: "nfs", Port: 2049, Proto: "tcp", Scan: scanNFS},
	{Name: "vnc", Port: 5900, Proto: "tcp", Scan: scanVNC},
	{Name: "zookeeper", Aliases: []string{"zk"}, Port: 2181, Proto: "tcp", Scan: scanZooKeeper},
	{Name: "mysql", Port: 3306, Proto: "tcp", Scan: scanMySQL},
}

func findServiceDef(name string) *serviceDef {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, d := range serviceDefs {
		if d.Name == name {
			return d
		}
		for _, alias := range d.Aliases {
			if alias == name {
				return d
			}
		}
	}
	return nil
}

func allServiceNames() string {
	names := make([]string, 0, len(serviceDefs))
	for _, d := range serviceDefs {
		names = append(names, d.Name)
	}
	return strings.Join(names, ",")
}

// selectedService is a catalog entry with a (possibly overridden) port.
type selectedService struct {
	def   *serviceDef
	port  int
	proto string
}

func (s *selectedService) id() string {
	return s.proto + "/" + strconv.Itoa(s.port)
}

// selection is the resolved set of services for this run.
type selection struct {
	items    []*selectedService
	byID     map[string]*serviceDef
	explicit bool // true when ips.txt lines must carry :port (more than one endpoint type)
	portSpec string
	names    string
}

func parseServiceSelection(spec string) (*selection, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = "ftp"
	}
	sel := &selection{byID: make(map[string]*serviceDef)}
	seen := make(map[string]struct{})
	var names []string

	add := func(def *serviceDef, port int) error {
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid port %d for service %s", port, def.Name)
		}
		proto := def.Proto
		if proto == "" {
			proto = "tcp"
		}
		item := &selectedService{def: def, port: port, proto: proto}
		id := item.id()
		if existing, ok := sel.byID[id]; ok {
			if existing != def {
				return fmt.Errorf("port %s is claimed by both %s and %s", id, existing.Name, def.Name)
			}
			return nil
		}
		sel.byID[id] = def
		sel.items = append(sel.items, item)
		if _, ok := seen[def.Name]; !ok {
			seen[def.Name] = struct{}{}
			names = append(names, def.Name)
		}
		return nil
	}

	for _, raw := range strings.Split(spec, ",") {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			continue
		}
		if tok == "all" {
			for _, def := range serviceDefs {
				if err := add(def, def.Port); err != nil {
					return nil, err
				}
			}
			continue
		}
		name := tok
		port := 0
		if idx := strings.LastIndex(tok, ":"); idx > 0 {
			name = tok[:idx]
			p, err := strconv.Atoi(tok[idx+1:])
			if err != nil {
				return nil, fmt.Errorf("invalid service spec %q", raw)
			}
			port = p
		}
		def := findServiceDef(name)
		if def == nil {
			return nil, fmt.Errorf("unknown service %q (available: %s)", name, allServiceNames())
		}
		if port == 0 {
			port = def.Port
		}
		if err := add(def, port); err != nil {
			return nil, err
		}
	}
	if len(sel.items) == 0 {
		return nil, fmt.Errorf("no services selected")
	}

	// Deterministic order: TCP ports ascending, then UDP.
	sort.SliceStable(sel.items, func(i, j int) bool {
		a, b := sel.items[i], sel.items[j]
		if a.proto != b.proto {
			return a.proto == "tcp"
		}
		return a.port < b.port
	})

	// Bare IPs in ips.txt/ledger are unambiguous only with a single endpoint type.
	sel.explicit = len(sel.items) > 1 || sel.items[0].port != sel.items[0].def.Port
	var tcpPorts, udpPorts []int
	for _, it := range sel.items {
		if it.proto == "udp" {
			udpPorts = append(udpPorts, it.port)
		} else {
			tcpPorts = append(tcpPorts, it.port)
		}
	}
	var parts []string
	for _, p := range tcpPorts {
		parts = append(parts, strconv.Itoa(p))
	}
	for _, p := range udpPorts {
		parts = append(parts, "U:"+strconv.Itoa(p))
	}
	sel.portSpec = strings.Join(parts, ",")
	sel.names = strings.Join(names, ",")
	return sel, nil
}

func (s *selection) lookup(proto string, port int) *serviceDef {
	return s.byID[proto+"/"+strconv.Itoa(port)]
}

// defaultEndpoint picks the service for a bare IP line: the only selected one,
// or FTP if it is among several selected services, otherwise the first.
func (s *selection) defaultService() *selectedService {
	if len(s.items) == 1 {
		return s.items[0]
	}
	for _, it := range s.items {
		if it.def.Name == "ftp" && it.proto == "tcp" && it.port == ftpPort {
			return it
		}
	}
	return s.items[0]
}

// parseEndpointLine parses an ips.txt/static line into an Endpoint.
func (s *selection) parseEndpointLine(line string) (Endpoint, bool) {
	tok := strings.TrimSpace(line)
	if tok == "" {
		return Endpoint{}, false
	}
	protoHint := ""
	if strings.HasSuffix(tok, "/udp") {
		protoHint = "udp"
		tok = strings.TrimSuffix(tok, "/udp")
	}
	if host, portStr, err := net.SplitHostPort(tok); err == nil {
		if net.ParseIP(host) == nil {
			return Endpoint{}, false
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return Endpoint{}, false
		}
		proto := "tcp"
		if protoHint == "udp" {
			proto = "udp"
		}
		def := s.lookup(proto, port)
		if def == nil {
			return Endpoint{}, false
		}
		return Endpoint{IP: canonicalIP(host), Port: port, Proto: proto, Svc: def}, true
	}
	if protoHint != "" {
		return Endpoint{}, false
	}
	if net.ParseIP(tok) == nil {
		return Endpoint{}, false
	}
	it := s.defaultService()
	return Endpoint{IP: canonicalIP(tok), Port: it.port, Proto: it.proto, Svc: it.def}, true
}

func (s *selection) describe() string {
	parts := make([]string, 0, len(s.items))
	for _, it := range s.items {
		parts = append(parts, fmt.Sprintf("%s=%s/%d", it.def.Name, it.proto, it.port))
	}
	return strings.Join(parts, ",")
}

// emitter delivers artifacts to the terminal/results.txt with the historical
// per-endpoint 8,000-result cap.
type emitter struct {
	ctx      context.Context
	ip       string
	service  string
	addr     string
	resultCh chan<- ScanResult
	count    int
	limit    int
	logOnce  sync.Once
}

func newEmitter(ctx context.Context, ep Endpoint, resultCh chan<- ScanResult) *emitter {
	return &emitter{
		ctx:      ctx,
		ip:       ep.IP,
		service:  ep.Svc.Name,
		addr:     ep.Addr(),
		resultCh: resultCh,
		limit:    maxFilesPerIP,
	}
}

// Emit records one discovered/listed artifact. It returns false when the
// per-endpoint cap is reached or the scan context is canceled.
func (em *emitter) Emit(artifact string) bool {
	if em.ctx.Err() != nil {
		return false
	}
	if em.count >= em.limit {
		em.logOnce.Do(func() {
			if em.service == "ftp" {
				log.Printf("Reached %d files for %s, stopping scan", em.limit, em.ip)
			} else {
				log.Printf("Reached %d results for %s (%s), stopping scan", em.limit, em.addr, em.service)
			}
		})
		return false
	}
	res := ScanResult{IP: em.ip, FilePath: artifact}
	select {
	case em.resultCh <- res:
	case <-em.ctx.Done():
		return false
	}
	writeToFile(res)
	em.count++
	return true
}
