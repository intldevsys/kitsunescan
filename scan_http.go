package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var probeHTTPClient = &http.Client{
	Transport: &http.Transport{
		Proxy:                 nil, // never route scans through an environment proxy
		DialContext:           (&net.Dialer{Timeout: probeTimeout}).DialContext,
		ResponseHeaderTimeout: 7 * time.Second,
		TLSHandshakeTimeout:   probeTimeout,
		DisableKeepAlives:     true,
	},
}

func httpGetProbe(ctx context.Context, addr, path string) (int, []byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://"+addr+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "kitsune/1.0")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	resp, err := probeHTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func jsonString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch x := v.(type) {
			case string:
				return x
			case float64:
				if x == float64(int64(x)) {
					return fmt.Sprintf("%.0f", x)
				}
				return fmt.Sprintf("%v", x)
			default:
				return fmt.Sprint(x)
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Elasticsearch
// ---------------------------------------------------------------------------

func scanElasticsearch(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	// Cluster summary first.
	if status, body, err := httpGetProbe(ctx, ep.Addr(), "/"); err == nil && status == http.StatusOK {
		var root map[string]any
		if json.Unmarshal(body, &root) == nil {
			if version, ok := root["version"].(map[string]any); ok {
				summary := fmt.Sprintf("cluster=%s version=%s", jsonString(root, "cluster_name"), jsonString(version, "number"))
				if tag := jsonString(root, "tagline"); tag != "" {
					summary += " tagline=" + truncateText(tag, 60)
				}
				if !em.Emit(artifactURL(ep, "/ ["+summary+"]")) {
					return
				}
			}
		}
	}

	indices := func(path string) ([]map[string]any, bool) {
		status, body, err := httpGetProbe(ctx, ep.Addr(), path)
		if err != nil || status != http.StatusOK {
			return nil, false
		}
		var rows []map[string]any
		if json.Unmarshal(body, &rows) != nil {
			return nil, false
		}
		return rows, true
	}

	rows, ok := indices("/_cat/indices?format=json&bytes=b&h=index,docs.count,store.size,health,status")
	if !ok {
		rows, ok = indices("/_cat/indices?format=json&bytes=b")
	}
	if !ok {
		return
	}
	for _, row := range rows {
		index := jsonString(row, "index")
		if index == "" {
			continue
		}
		details := make([]string, 0, 4)
		if v := jsonString(row, "docs.count"); v != "" {
			details = append(details, "docs="+v)
		}
		if v := jsonString(row, "store.size"); v != "" {
			details = append(details, "size="+v)
		}
		if v := jsonString(row, "status", "health"); v != "" {
			details = append(details, "status="+v)
		}
		artifact := artifactURL(ep, "/"+sanitizeArtifact(index))
		if len(details) > 0 {
			artifact += " (" + strings.Join(details, " ") + ")"
		}
		if !em.Emit(artifact) {
			return
		}
	}
}

// ---------------------------------------------------------------------------
// CouchDB
// ---------------------------------------------------------------------------

func scanCouchDB(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	status, body, err := httpGetProbe(ctx, ep.Addr(), "/_all_dbs")
	if err != nil || status != http.StatusOK {
		return
	}
	var dbs []string
	if json.Unmarshal(body, &dbs) != nil {
		return
	}
	if len(dbs) == 0 {
		em.Emit(artifactURL(ep, "/ [open, no databases]"))
		return
	}
	for _, db := range dbs {
		if db == "" {
			continue
		}
		escaped := url.PathEscape(db)
		details := ""
		if st, infoBody, err := httpGetProbe(ctx, ep.Addr(), "/"+escaped); err == nil && st == http.StatusOK {
			var info map[string]any
			if json.Unmarshal(infoBody, &info) == nil {
				if count := jsonString(info, "doc_count"); count != "" {
					details = " (docs=" + count + ")"
				}
			}
		}
		if !em.Emit(artifactURL(ep, "/"+sanitizeArtifact(db)+details)) {
			return
		}
		remaining := em.limit - em.count
		if remaining <= 0 {
			return
		}
		st, docsBody, err := httpGetProbe(ctx, ep.Addr(), fmt.Sprintf("/%s/_all_docs?limit=%d", escaped, remaining))
		if err != nil || st != http.StatusOK {
			continue
		}
		var result struct {
			Rows []struct {
				ID  string `json:"id"`
				Key string `json:"key"`
			} `json:"rows"`
		}
		if json.Unmarshal(docsBody, &result) != nil {
			continue
		}
		for _, row := range result.Rows {
			id := row.ID
			if id == "" {
				id = row.Key
			}
			if id == "" {
				continue
			}
			if !em.Emit(artifactURL(ep, "/"+sanitizeArtifact(db)+"/"+sanitizeArtifact(id))) {
				return
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Docker Engine API (plain HTTP, typically 2375)
// ---------------------------------------------------------------------------

func scanDocker(ctx context.Context, ep Endpoint, cfg *scanConfig, em *emitter) {
	status, body, err := httpGetProbe(ctx, ep.Addr(), "/version")
	if err != nil || status != http.StatusOK {
		return
	}
	var version map[string]any
	if json.Unmarshal(body, &version) != nil {
		return
	}
	apiVersion := jsonString(version, "ApiVersion")
	engineVersion := jsonString(version, "Version")
	if apiVersion == "" && engineVersion == "" {
		return
	}
	summary := fmt.Sprintf("engine=%s api=%s os=%s arch=%s", engineVersion, apiVersion, jsonString(version, "Os"), jsonString(version, "Arch"))
	if !em.Emit(artifactURL(ep, "/ ["+strings.TrimSpace(summary)+"]")) {
		return
	}

	status, body, err = httpGetProbe(ctx, ep.Addr(), "/containers/json?all=1")
	if err != nil || status != http.StatusOK {
		return
	}
	var containers []map[string]any
	if json.Unmarshal(body, &containers) != nil {
		return
	}
	for _, ctr := range containers {
		name := jsonString(ctr, "Id")
		if len(name) > 12 {
			name = name[:12]
		}
		if names, ok := ctr["Names"].([]any); ok && len(names) > 0 {
			if s, ok := names[0].(string); ok && s != "" {
				name = strings.TrimPrefix(s, "/")
			}
		}
		if name == "" {
			continue
		}
		details := make([]string, 0, 3)
		if img := jsonString(ctr, "Image"); img != "" {
			details = append(details, "image="+truncateText(img, 80))
		}
		if state := jsonString(ctr, "State"); state != "" {
			details = append(details, "state="+state)
		}
		if st := jsonString(ctr, "Status"); st != "" {
			details = append(details, "status="+truncateText(st, 60))
		}
		artifact := artifactURL(ep, "/containers/"+sanitizeArtifact(name))
		if len(details) > 0 {
			artifact += " (" + strings.Join(details, " ") + ")"
		}
		if !em.Emit(artifact) {
			return
		}
	}
}
