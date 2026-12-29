package main

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

//go:embed web/index.html web/style.css web/app.js
var uiWebFS embed.FS

type uiServer struct {
	reg     *uiRegistry
	jobs    *uiJobManager
	started time.Time
	version string
}

func writeUIJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeUIError(w http.ResponseWriter, status int, err error) {
	writeUIJSON(w, status, map[string]any{"error": err.Error()})
}

func (s *uiServer) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[kitsuneui] recovered panic on %s: %v", r.URL.Path, rec)
				// Headers may already be sent for /api/raw; best effort only.
				defer func() { recover() }()
				writeUIError(w, http.StatusInternalServerError, fmt.Errorf("internal error: %v", rec))
			}
		}()
		h(w, r)
	}
}

func (s *uiServer) sourceFromQuery(w http.ResponseWriter, r *http.Request) (*uiSource, bool) {
	id := r.URL.Query().Get("source")
	src, ok := s.reg.Get(id)
	if !ok {
		writeUIError(w, http.StatusNotFound, fmt.Errorf("unknown source %q", id))
		return nil, false
	}
	return src, true
}

func (s *uiServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	providers := map[string]int{}
	for p, port := range uiProviderPorts {
		providers[p] = port
	}
	writeUIJSON(w, http.StatusOK, map[string]any{
		"download_dir": s.jobs.destRoot,
		"results_file": s.reg.resultsTxt,
		"db_file":      s.reg.dbFile,
		"providers":    providers,
		"version":      s.version,
	})
}

func (s *uiServer) handleSources(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeUIJSON(w, http.StatusOK, map[string]any{"sources": s.reg.All()})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		var req struct {
			Provider string `json:"provider"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			User     string `json:"user"`
			Password string `json:"password"`
			Label    string `json:"label"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeUIError(w, http.StatusBadRequest, err)
			return
		}
		src, err := s.reg.AddManual(req.Provider, req.Host, req.Port, req.User, req.Password, req.Label)
		if err != nil {
			writeUIError(w, http.StatusBadRequest, err)
			return
		}
		writeUIJSON(w, http.StatusOK, map[string]any{"source": src})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *uiServer) handleSourceRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeUIError(w, http.StatusBadRequest, err)
		return
	}
	writeUIJSON(w, http.StatusOK, map[string]any{"removed": s.reg.RemoveManual(req.ID)})
}

func (s *uiServer) handleRescan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	err := s.reg.Rescan()
	resp := map[string]any{"sources": s.reg.All()}
	if err != nil {
		resp["warning"] = err.Error()
	}
	writeUIJSON(w, http.StatusOK, resp)
}

func (s *uiServer) handleShares(w http.ResponseWriter, r *http.Request) {
	src, ok := s.sourceFromQuery(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	b, err := newUIBackend(ctx, src)
	if err != nil {
		writeUIError(w, http.StatusBadGateway, err)
		return
	}
	defer b.Close()
	shares, err := b.Shares(ctx)
	if err != nil {
		writeUIError(w, http.StatusBadGateway, err)
		return
	}
	writeUIJSON(w, http.StatusOK, map[string]any{"shares": shares})
}

func (s *uiServer) handleList(w http.ResponseWriter, r *http.Request) {
	src, ok := s.sourceFromQuery(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	share := q.Get("share")
	if share == "" {
		writeUIError(w, http.StatusBadRequest, fmt.Errorf("share is required"))
		return
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	b, err := newUIBackend(ctx, src)
	if err != nil {
		writeUIError(w, http.StatusBadGateway, err)
		return
	}
	defer b.Close()
	res, err := b.List(ctx, share, q.Get("path"), offset, limit)
	if err != nil {
		writeUIError(w, http.StatusBadGateway, err)
		return
	}
	writeUIJSON(w, http.StatusOK, res)
}

func (s *uiServer) handleRaw(w http.ResponseWriter, r *http.Request) {
	src, ok := s.sourceFromQuery(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	share := q.Get("share")
	p := q.Get("path")
	if share == "" || p == "" {
		writeUIError(w, http.StatusBadRequest, fmt.Errorf("share and path are required"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	b, err := newUIBackend(ctx, src)
	if err != nil {
		writeUIError(w, http.StatusBadGateway, err)
		return
	}
	defer b.Close()
	content, err := b.Open(ctx, share, p)
	if err != nil {
		writeUIError(w, http.StatusBadGateway, err)
		return
	}
	defer content.Reader.Close()
	name := content.Name
	if name == "" {
		name = path.Base(p)
	}
	ct := content.ContentType
	if ct == "" {
		ct = uiMimeFor(name)
	}
	w.Header().Set("Content-Type", ct)
	if content.Size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(content.Size, 10))
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	disp := "inline"
	if q.Get("download") == "1" || q.Get("inline") != "1" {
		disp = "attachment"
	}
	ascii := sanitizeLocalName(name)
	w.Header().Set("Content-Disposition", fmt.Sprintf("%s; filename=%q; filename*=UTF-8''%s", disp, ascii, url.PathEscape(name)))
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.Copy(w, content.Reader); err != nil && r.Context().Err() == nil {
		log.Printf("[kitsuneui] stream %s %s/%s: %v", src.ID, share, p, err)
	}
}

func (s *uiServer) handleCopy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req struct {
		Source string `json:"source"`
		Share  string `json:"share"`
		Path   string `json:"path"`
		Type   string `json:"type"`
		Name   string `json:"name"`
		Subdir string `json:"subdir"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeUIError(w, http.StatusBadRequest, err)
		return
	}
	job, err := s.jobs.StartCopy(req.Source, req.Share, req.Path, req.Type, req.Name, req.Subdir)
	if err != nil {
		writeUIError(w, http.StatusBadRequest, err)
		return
	}
	writeUIJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *uiServer) handleJobs(w http.ResponseWriter, r *http.Request) {
	writeUIJSON(w, http.StatusOK, map[string]any{"jobs": s.jobs.List()})
}

func (s *uiServer) handleJobCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeUIError(w, http.StatusBadRequest, err)
		return
	}
	writeUIJSON(w, http.StatusOK, map[string]any{"canceling": s.jobs.Cancel(req.ID)})
}

func (s *uiServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	data, err := uiWebFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}

func (s *uiServer) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/static/")
	if name != "app.js" && name != "style.css" {
		http.NotFound(w, r)
		return
	}
	data, err := uiWebFS.ReadFile("web/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if strings.HasSuffix(name, ".js") {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}

func (s *uiServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/static/", s.handleAsset)
	mux.HandleFunc("/api/config", s.guard(s.handleConfig))
	mux.HandleFunc("/api/sources", s.guard(s.handleSources))
	mux.HandleFunc("/api/sources/remove", s.guard(s.handleSourceRemove))
	mux.HandleFunc("/api/rescan", s.guard(s.handleRescan))
	mux.HandleFunc("/api/shares", s.guard(s.handleShares))
	mux.HandleFunc("/api/list", s.guard(s.handleList))
	mux.HandleFunc("/api/raw", s.guard(s.handleRaw))
	mux.HandleFunc("/api/copy", s.guard(s.handleCopy))
	mux.HandleFunc("/api/jobs", s.guard(s.handleJobs))
	mux.HandleFunc("/api/jobs/cancel", s.guard(s.handleJobCancel))
	return mux
}

func runUI(ctx context.Context, addr, resultsPath, dbPath, dest string) error {
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	reg := newUIRegistry(resultsPath, dbPath)
	jobs := newJobManager(reg, dest)
	if err := os.MkdirAll(jobs.destRoot, 0755); err != nil {
		return fmt.Errorf("create download dir: %w", err)
	}
	srv := &uiServer{reg: reg, jobs: jobs, started: time.Now(), version: "1.0"}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	urlStr := "http://" + ln.Addr().String()
	log.Printf("[kitsuneui] browsing %d discovered source(s) from %s + %s", len(reg.All()), resultsPath, dbPath)
	log.Printf("[kitsuneui] copy destination: %s", jobs.destRoot)
	log.Printf("[kitsuneui] open %s", urlStr)
	fmt.Printf("Kitsune Share Browser: %s\nDownloads/copies go to: %s\n", urlStr, jobs.destRoot)

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()
	err = httpSrv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
