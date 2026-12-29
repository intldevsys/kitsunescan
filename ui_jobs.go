package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type uiJob struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	Provider    string `json:"provider"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Share       string `json:"share"`
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	Dest        string `json:"dest"`
	Status      string `json:"status"` // running, done, done_with_errors, canceled, error
	Current     string `json:"current,omitempty"`
	FilesDone   int64  `json:"files_done"`
	FilesTotal  int64  `json:"files_total"`
	BytesDone   int64  `json:"bytes_done"`
	Errors      int64  `json:"errors"`
	LastError   string `json:"last_error,omitempty"`
	CreatedUnix int64  `json:"created_unix"`
	UpdatedUnix int64  `json:"updated_unix"`
	cancel      context.CancelFunc
}

type uiJobManager struct {
	mu       sync.Mutex
	jobs     map[string]*uiJob
	order    []string
	seq      int64
	registry *uiRegistry
	destRoot string
}

func newJobManager(reg *uiRegistry, destRoot string) *uiJobManager {
	abs, err := filepath.Abs(destRoot)
	if err == nil {
		destRoot = abs
	}
	return &uiJobManager{jobs: map[string]*uiJob{}, registry: reg, destRoot: destRoot}
}

func (jm *uiJobManager) List() []uiJob {
	jm.mu.Lock()
	defer jm.mu.Unlock()
	out := make([]uiJob, 0, len(jm.order))
	for i := len(jm.order) - 1; i >= 0; i-- {
		j := jm.jobs[jm.order[i]]
		if j != nil {
			out = append(out, *j)
		}
	}
	return out
}

func (jm *uiJobManager) Cancel(id string) bool {
	jm.mu.Lock()
	j := jm.jobs[id]
	jm.mu.Unlock()
	if j == nil || j.cancel == nil {
		return false
	}
	j.cancel()
	return true
}

func (jm *uiJobManager) update(id string, fn func(*uiJob)) {
	jm.mu.Lock()
	if j := jm.jobs[id]; j != nil {
		fn(j)
		j.UpdatedUnix = time.Now().UnixMilli()
	}
	jm.mu.Unlock()
}

func (jm *uiJobManager) addBytes(id string, n int64) {
	jm.update(id, func(j *uiJob) { j.BytesDone += n })
}

func (jm *uiJobManager) addTotal(id string, n int64) {
	jm.update(id, func(j *uiJob) { j.FilesTotal += n })
}

func (jm *uiJobManager) addDone(id string, n int64) {
	jm.update(id, func(j *uiJob) { j.FilesDone += n })
}

func (jm *uiJobManager) setCurrent(id, cur string) {
	jm.update(id, func(j *uiJob) { j.Current = cur })
}

func (jm *uiJobManager) recordError(id string, err error) {
	jm.update(id, func(j *uiJob) {
		j.Errors++
		j.LastError = err.Error()
	})
}

func (jm *uiJobManager) pruneLocked() {
	for len(jm.order) > 100 {
		oldest := jm.order[0]
		j := jm.jobs[oldest]
		if j != nil && j.Status == "running" {
			break
		}
		delete(jm.jobs, oldest)
		jm.order = jm.order[1:]
	}
}

func localEntryFilename(e uiEntry, provider string) string {
	if e.Type == "doc" {
		name := sanitizeLocalName(e.Name)
		if provider != "memcached" && filepath.Ext(name) == "" {
			name += ".json"
		}
		return name
	}
	if e.Name != "" {
		return sanitizeLocalName(e.Name)
	}
	return sanitizeLocalName(path.Base(e.Path))
}

func buildJobDest(root, subdir, provider, host string, port int, share string, rel string, kind string, name string) (string, error) {
	if err := os.MkdirAll(root, 0755); err != nil {
		return "", err
	}
	base := root
	if sub := cleanRel(subdir); sub != "" {
		var err error
		base, err = safeLocalJoin(base, strings.Split(sub, "/")...)
		if err != nil {
			return "", err
		}
	}
	hostDir := sanitizeLocalName(host + "_" + fmt.Sprintf("%d", port))
	base = filepath.Join(base, sanitizeLocalName(provider), hostDir, sanitizeLocalName(share))
	switch kind {
	case "dir":
		if rel = cleanRel(rel); rel != "" {
			var err error
			base, err = safeLocalJoin(base, strings.Split(rel, "/")...)
			if err != nil {
				return "", err
			}
		}
	case "doc":
		if err := os.MkdirAll(base, 0755); err != nil {
			return "", err
		}
		base = filepath.Join(base, localEntryFilename(uiEntry{Name: name, Path: rel, Type: "doc"}, provider))
	default: // file
		if rel = cleanRel(rel); rel != "" {
			parts := strings.Split(rel, "/")
			for i := range parts {
				parts[i] = sanitizeLocalName(parts[i])
			}
			base = filepath.Join(append([]string{base}, parts...)...)
		} else {
			base = filepath.Join(base, sanitizeLocalName(name))
		}
	}
	abs, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	return abs, nil
}

// StartCopy begins a background copy of one file/document or a recursive dir.
func (jm *uiJobManager) StartCopy(sourceID, share, rel, kind, name, subdir string) (*uiJob, error) {
	src, ok := jm.registry.Get(sourceID)
	if !ok {
		return nil, errors.New("unknown source")
	}
	if share == "" {
		return nil, errors.New("share is required")
	}
	if kind == "" {
		kind = "dir"
	}
	rel = cleanRel(rel)
	dest, err := buildJobDest(jm.destRoot, subdir, src.Provider, src.Host, src.Port, share, rel, kind, name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now().UnixMilli()
	jm.mu.Lock()
	jm.seq++
	id := fmt.Sprintf("job-%d", jm.seq)
	j := &uiJob{
		ID: id, Source: sourceID, Provider: src.Provider, Host: src.Host, Port: src.Port,
		Share: share, Path: rel, Kind: kind, Dest: dest, Status: "running",
		Current: rel, CreatedUnix: now, UpdatedUnix: now, cancel: cancel,
	}
	jm.jobs[id] = j
	jm.order = append(jm.order, id)
	jm.pruneLocked()
	jm.mu.Unlock()

	go jm.runJob(ctx, j, src)
	cp := *j
	return &cp, nil
}

func (jm *uiJobManager) finish(id, status string, err error) {
	jm.update(id, func(j *uiJob) {
		if err != nil {
			j.Errors++
			j.LastError = err.Error()
			if status == "done" {
				status = "done_with_errors"
			}
		}
		j.Status = status
		j.Current = ""
		j.cancel = nil
	})
}

func (jm *uiJobManager) runJob(ctx context.Context, j *uiJob, src *uiSource) {
	defer func() {
		if r := recover(); r != nil {
			jm.finish(j.ID, "error", fmt.Errorf("panic: %v", r))
		}
	}()
	backend, err := newUIBackend(ctx, src)
	if err != nil {
		jm.finish(j.ID, "error", err)
		return
	}
	defer backend.Close()

	if j.Kind == "dir" {
		if err := os.MkdirAll(j.Dest, 0755); err != nil {
			jm.finish(j.ID, "error", err)
			return
		}
		err = jm.copyDir(ctx, backend, src, j, j.Share, j.Path, j.Dest)
	} else {
		jm.addTotal(j.ID, 1)
		err = jm.copyOne(ctx, backend, src, j.Share, j.Path, j.Kind, j.Dest, j.ID)
		if err == nil {
			jm.addDone(j.ID, 1)
		}
	}
	switch {
	case ctx.Err() != nil || errors.Is(err, context.Canceled):
		jm.finish(j.ID, "canceled", nil)
	case err != nil:
		jm.finish(j.ID, "error", err)
	default:
		jm.mu.Lock()
		hadErrors := jm.jobs[j.ID].Errors > 0
		jm.mu.Unlock()
		if hadErrors {
			jm.finish(j.ID, "done_with_errors", nil)
		} else {
			jm.finish(j.ID, "done", nil)
		}
	}
}

func (jm *uiJobManager) copyDir(ctx context.Context, b uiBackend, src *uiSource, j *uiJob, share, relDir, destDir string) error {
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return err
	}
	offset := 0
	for page := 0; page < 100000; page++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		res, err := b.List(ctx, share, relDir, offset, 500)
		if err != nil {
			return fmt.Errorf("list %s: %w", relDir, err)
		}
		if len(res.Entries) == 0 {
			return nil
		}
		for _, e := range res.Entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			jm.setCurrent(j.ID, joinRel(relDir, e.Name))
			if e.Type == "dir" {
				sub := filepath.Join(destDir, sanitizeLocalName(e.Name))
				if err := jm.copyDir(ctx, b, src, j, share, e.Path, sub); err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					jm.recordError(j.ID, err)
				}
				continue
			}
			jm.addTotal(j.ID, 1)
			destFile := filepath.Join(destDir, localEntryFilename(e, src.Provider))
			if err := jm.copyOne(ctx, b, src, share, e.Path, e.Type, destFile, j.ID); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				jm.recordError(j.ID, fmt.Errorf("%s: %w", e.Path, err))
				continue
			}
			jm.addDone(j.ID, 1)
		}
		if res.Next < 0 || res.Next == offset {
			return nil
		}
		offset = res.Next
	}
	return nil
}

// copyOne streams a single entry to dest via a .part file and renames on success.
func (jm *uiJobManager) copyOne(ctx context.Context, b uiBackend, src *uiSource, share, rel, kind, dest, jobID string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}
	if dc, ok := b.(uiDirectCopier); ok && kind != "doc" {
		if err := dc.CopyTo(ctx, share, rel, dest); err != nil {
			return err
		}
		if info, err := os.Stat(dest); err == nil {
			jm.addBytes(jobID, info.Size())
		}
		return nil
	}
	content, err := b.Open(ctx, share, rel)
	if err != nil {
		return err
	}
	defer content.Reader.Close()
	part := dest + ".part"
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	buf := make([]byte, 64*1024)
	var written int64
	for {
		if err := ctx.Err(); err != nil {
			f.Close()
			_ = os.Remove(part)
			return err
		}
		n, rerr := content.Reader.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				_ = os.Remove(part)
				return werr
			}
			written += int64(n)
			jm.addBytes(jobID, int64(n))
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			f.Close()
			_ = os.Remove(part)
			return rerr
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(part)
		return err
	}
	if err := os.Rename(part, dest); err != nil {
		_ = os.Remove(part)
		return err
	}
	if !content.ModTime.IsZero() {
		_ = os.Chtimes(dest, content.ModTime, content.ModTime)
	}
	return nil
}
