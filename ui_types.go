package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Shared types for kitsuneui
// ---------------------------------------------------------------------------

type uiShare struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"` // files, share, module, export, index, database, collection, cache
	Detail string `json:"detail,omitempty"`
}

type uiEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Type    string `json:"type"` // dir, file, doc
	Size    int64  `json:"size"`
	ModTime string `json:"modtime,omitempty"`
	Extra   string `json:"extra,omitempty"`
}

type uiListResult struct {
	Entries []uiEntry `json:"entries"`
	Total   int       `json:"total"` // -1 if unknown
	Next    int       `json:"next"`  // -1 if no more pages
}

type uiContent struct {
	Reader      io.ReadCloser
	Size        int64
	ModTime     time.Time
	Name        string
	ContentType string
}

type uiBackend interface {
	Shares(ctx context.Context) ([]uiShare, error)
	List(ctx context.Context, share, relPath string, offset, limit int) (uiListResult, error)
	Open(ctx context.Context, share, relPath string) (uiContent, error)
	Close() error
}

// uiDirectCopier lets a backend copy straight to a local path (rsync).
type uiDirectCopier interface {
	CopyTo(ctx context.Context, share, relPath, dest string) error
}

var uiProviderPorts = map[string]int{
	"ftp":           21,
	"smb":           445,
	"rsync":         873,
	"nfs":           2049,
	"elasticsearch": 9200,
	"couchdb":       5984,
	"mongodb":       27017,
	"redis":         6379,
	"memcached":     11211,
}

var uiDefaultPortProviders = map[int]string{
	21:    "ftp",
	445:   "smb",
	873:   "rsync",
	2049:  "nfs",
	9200:  "elasticsearch",
	5984:  "couchdb",
	27017: "mongodb",
	6379:  "redis",
	11211: "memcached",
}

func uiSupportedProvider(name string) (string, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "ftp", "smb", "rsync", "nfs", "elasticsearch", "couchdb", "mongodb", "memcached":
		return name, true
	case "elastic", "es":
		return "elasticsearch", true
	case "couch":
		return "couchdb", true
	case "mongo":
		return "mongodb", true
	case "memcache", "mc":
		return "memcached", true
	}
	return "", false
}

func newUIBackend(ctx context.Context, src *uiSource) (uiBackend, error) {
	switch src.Provider {
	case "ftp":
		return newFTPUI(ctx, src)
	case "smb":
		return newSMBUI(ctx, src)
	case "rsync":
		return &rsyncUI{src: src}, nil
	case "nfs":
		return newNFSUI(ctx, src)
	case "elasticsearch":
		return &esUI{src: src}, nil
	case "couchdb":
		return &couchUI{src: src}, nil
	case "mongodb":
		return newMongoUI(ctx, src)
	case "redis":
		return &redisUI{src: src, db: -1}, nil
	case "memcached":
		return &memcacheUI{src: src}, nil
	default:
		return nil, fmt.Errorf("provider %q is not browseable", src.Provider)
	}
}

func uiMimeFor(name string) string {
	if ct := mime.TypeByExtension(strings.ToLower(filepath.Ext(name))); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

func uiBytesReader(data []byte, name, ct string) uiContent {
	return uiContent{
		Reader:      io.NopCloser(strings.NewReader(string(data))),
		Size:        int64(len(data)),
		Name:        name,
		ContentType: ct,
	}
}

func uiPrettyJSON(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []byte(fmt.Sprintf("%v", v))
	}
	return append(b, '\n')
}

func cleanRel(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = path.Clean("/" + p)
	p = strings.TrimPrefix(p, "/")
	if p == "." {
		return ""
	}
	return p
}

func joinRel(base, name string) string {
	if base == "" {
		return name
	}
	return base + "/" + name
}

func splitRel(p string) []string {
	p = cleanRel(p)
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// sanitizeLocalName keeps remote names from escaping our destination tree.
func sanitizeLocalName(name string) string {
	name = strings.ReplaceAll(name, "/", "_")
	name = strings.ReplaceAll(name, "\\", "_")
	name = strings.ReplaceAll(name, "\x00", "_")
	if name == "" || name == "." || name == ".." {
		return "_"
	}
	return name
}

func safeLocalJoin(base string, elems ...string) (string, error) {
	out := base
	for _, e := range elems {
		e = sanitizeLocalName(e)
		out = filepath.Join(out, e)
	}
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	outAbs, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	if outAbs != baseAbs && !strings.HasPrefix(outAbs, baseAbs+string(filepath.Separator)) {
		return "", errors.New("destination escapes download directory")
	}
	return outAbs, nil
}

// ---------------------------------------------------------------------------
// Source registry (results.txt + scanned.db discovery + manual connections)
// ---------------------------------------------------------------------------

type uiSource struct {
	ID         string `json:"id"`
	Provider   string `json:"provider"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	User       string `json:"user,omitempty"`
	Pass       string `json:"-"`
	Label      string `json:"label,omitempty"`
	Discovered bool   `json:"discovered"`
	HasResults bool   `json:"has_results"`
	Manual     bool   `json:"manual"`
	HasPass    bool   `json:"has_password"`
}

func (s *uiSource) Addr() string {
	return net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
}

func makeSourceID(provider, host string, port int) string {
	return provider + "://" + net.JoinHostPort(host, strconv.Itoa(port))
}

type uiRegistry struct {
	mu         sync.Mutex
	manual     map[string]*uiSource
	discovered map[string]*uiSource
	resultsTxt string
	dbFile     string
}

func newUIRegistry(resultsTxt, dbFile string) *uiRegistry {
	r := &uiRegistry{manual: map[string]*uiSource{}, discovered: map[string]*uiSource{}, resultsTxt: resultsTxt, dbFile: dbFile}
	_ = r.Rescan()
	return r
}

func (r *uiRegistry) Rescan() error {
	found := map[string]*uiSource{}
	var firstErr error

	if data, err := os.ReadFile(r.resultsTxt); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if !strings.HasPrefix(line, "[") {
				continue
			}
			end := strings.Index(line, "] ")
			if end < 2 {
				continue
			}
			ip := strings.TrimSpace(line[1:end])
			rest := strings.TrimSpace(line[end+2:])
			if ip == "" || rest == "" {
				continue
			}
			provider := ""
			host := ip
			port := 0
			if strings.HasPrefix(rest, "/") {
				provider, port = "ftp", 21
			} else if idx := strings.Index(rest, "://"); idx > 0 {
				scheme := strings.ToLower(rest[:idx])
				p, ok := uiSupportedProvider(scheme)
				if !ok {
					continue
				}
				provider = p
				if u, err := url.Parse(rest); err == nil && u.Hostname() != "" {
					host = u.Hostname()
					if u.Port() != "" {
						port, _ = strconv.Atoi(u.Port())
					}
				}
				if port == 0 {
					port = uiProviderPorts[provider]
				}
			} else {
				continue
			}
			if port <= 0 || port > 65535 {
				continue
			}
			id := makeSourceID(provider, host, port)
			src := found[id]
			if src == nil {
				src = &uiSource{ID: id, Provider: provider, Host: host, Port: port, Discovered: true}
				found[id] = src
			}
			src.HasResults = true
		}
	} else if !os.IsNotExist(err) {
		firstErr = err
	}

	if data, err := os.ReadFile(r.dbFile); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.Contains(line, "/") {
				if _, _, err := net.ParseCIDR(line); err == nil {
					continue
				}
			}
			provider := ""
			host := ""
			port := 0
			if strings.HasSuffix(line, "/udp") {
				continue
			}
			if h, pstr, err := net.SplitHostPort(line); err == nil {
				if net.ParseIP(h) == nil {
					continue
				}
				p, err := strconv.Atoi(pstr)
				if err != nil {
					continue
				}
				prov, ok := uiDefaultPortProviders[p]
				if !ok {
					continue
				}
				provider, host, port = prov, h, p
			} else if net.ParseIP(line) != nil {
				provider, host, port = "ftp", line, 21
			} else {
				continue
			}
			id := makeSourceID(provider, host, port)
			if _, exists := found[id]; !exists {
				found[id] = &uiSource{ID: id, Provider: provider, Host: host, Port: port, Discovered: true}
			}
		}
	} else if !os.IsNotExist(err) && firstErr == nil {
		firstErr = err
	}

	r.mu.Lock()
	r.discovered = found
	r.mu.Unlock()
	return firstErr
}

func canonicalHostPort(host string, port int) (string, int, error) {
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(host, "http://")
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimSuffix(host, "/")
	if host == "" {
		return "", 0, errors.New("host is required")
	}
	if strings.ContainsAny(host, "/ \t\r\n") {
		return "", 0, errors.New("invalid host")
	}
	// Allow "host:port" in the host box when port is not given.
	if h, pstr, err := net.SplitHostPort(host); err == nil {
		if p, err := strconv.Atoi(pstr); err == nil && p > 0 && p <= 65535 {
			if port == 0 {
				port = p
			}
			host = h
		}
	}
	if port == 0 {
		return host, 0, errors.New("port is required")
	}
	if port < 1 || port > 65535 {
		return "", 0, errors.New("invalid port")
	}
	return host, port, nil
}

func (r *uiRegistry) AddManual(provider, host string, port int, user, pass, label string) (*uiSource, error) {
	p, ok := uiSupportedProvider(provider)
	if !ok {
		return nil, fmt.Errorf("unsupported provider %q", provider)
	}
	if port == 0 {
		port = uiProviderPorts[p]
	}
	host, port, err := canonicalHostPort(host, port)
	if err != nil {
		return nil, err
	}
	id := makeSourceID(p, host, port)
	src := &uiSource{
		ID: id, Provider: p, Host: host, Port: port,
		User: strings.TrimSpace(user), Pass: pass, Label: strings.TrimSpace(label),
		Manual: true, HasPass: pass != "",
	}
	r.mu.Lock()
	r.manual[id] = src
	r.mu.Unlock()
	return src, nil
}

func (r *uiRegistry) RemoveManual(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.manual[id]; !ok {
		return false
	}
	delete(r.manual, id)
	return true
}

func (r *uiRegistry) Get(id string) (*uiSource, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok := r.manual[id]; ok {
		cp := *m
		if d, ok := r.discovered[id]; ok {
			cp.Discovered = true
			cp.HasResults = d.HasResults
		}
		return &cp, true
	}
	if d, ok := r.discovered[id]; ok {
		cp := *d
		return &cp, true
	}
	return nil, false
}

func (r *uiRegistry) All() []uiSource {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := make(map[string]struct{}, len(r.manual)+len(r.discovered))
	out := make([]uiSource, 0, len(r.manual)+len(r.discovered))
	for id, m := range r.manual {
		cp := *m
		if d, ok := r.discovered[id]; ok {
			cp.Discovered = true
			cp.HasResults = d.HasResults
		}
		cp.HasPass = cp.Pass != ""
		out = append(out, cp)
		seen[id] = struct{}{}
	}
	for id, d := range r.discovered {
		if _, ok := seen[id]; ok {
			continue
		}
		cp := *d
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HasResults != out[j].HasResults {
			return out[i].HasResults
		}
		if out[i].Discovered != out[j].Discovered {
			return out[i].Discovered
		}
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out
}
