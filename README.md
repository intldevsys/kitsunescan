# Kitsune 2.0

> **Anonymous-service scanner + Share Browser** — fast, read-only discovery of exposed services, with an embedded web UI for browsing what it finds.

```text
 /$$       /$$   /$$                                                 
| $$      |__/  | $$                                                 
| $$   /$$ /$$ /$$$$$$   /$$$$$$$ /$$   /$$ /$$$$$$$   /$$$$$$       
| $$  /$$/| $$|_  $$_/  /$$_____/| $$  | $$| $$__  $$ /$$__  $$      
| $$$$$$/ | $$  | $$   |  $$$$$$ | $$  | $$| $$  \ $$| $$$$$$$$      
| $$_  $$ | $$  | $$ /$$\____  $$| $$  | $$| $$  | $$| $$_____/      
| $$ \  $$| $$  |  $$$$//$$$$$$$/|  $$$$$$/| $$  | $$|  $$$$$$$      
|__/  \__/|__/   \___/ |_______/  \______/ |__/  |__/ \_______/      
```

[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![UI](https://img.shields.io/badge/Share%20Browser-embedded-blueviolet)](#share-browser)

Kitsune is a high-performance, read-only scanner for services that are frequently exposed without
authentication: FTP, SMB, rsync, NFS, Redis, Memcached, MongoDB, Elasticsearch, CouchDB, MySQL,
Docker Engine, VNC, and ZooKeeper. It pairs a `masscan`-fed live discovery pipeline with **`kitsuneui`**, a self-contained
browser-based companion UI for turning scan results into browsable files, documents, and cache
keys.

> [!IMPORTANT]
> Kitsune is for authorized security research and administration. Only scan or interact with
> systems you own or have explicit written permission to test. The scanner is read-only, but
> exposed services can contain private data.

## What's new in 2.0

- **Companion web UI (`kitsuneui`)** — the browser-based front-end for `results.txt` and
  `scanned.db`. The same binary switches into UI mode when invoked as `kitsuneui` (or with `-ui`);
  assets are embedded, so no Node.js, npm, or separate frontend build is required.
- **Browse, not just scan** — explore FTP roots, SMB shares, rsync modules, NFSv3 exports,
  Elasticsearch indices, CouchDB databases, MongoDB collections/documents, Redis keys, and
  Memcached keys from one interface.
- **Source discovery from existing scans** — the UI loads discovered sources from `results.txt`
  and `scanned.db`: results-confirmed hosts appear first, ledger-only endpoints sit behind a toggle,
  and **Rescan** re-reads both files without restarting the server.
- **Manual targets** — connect directly to a host with optional credentials or a label; manual
  targets live in server memory for the current session.
- **Background copy jobs** — copy a single file, document, key, or an entire share/folder
  recursively to the local machine. Jobs show live progress and can be canceled.
- **Safe local mirroring** — copies stream through `.part` files before being renamed; rsync
  backends prefer direct `rsync` transfers. Files land under
  `<ui-dest>/<provider>/<host>_<port>/<share>/...`; document records are saved as `.json` where
  appropriate.
- **In-browser previews** — text/code, images, audio, video, and PDF previews where supported;
  large or binary files fall back to download or local copy.
- **Pure-Go NFS v3 browsing** — the Share Browser speaks ONC-RPC/MOUNT/NFS directly for exports;
  the scanner also fingerprints NFSv4 when rpcbind/mountd is unavailable.
- **Self-contained distribution** — the UI is embedded into the Go binary with `go:embed`; one
  executable can scan and serve the browser.

## How it works

```mermaid
flowchart LR
    M["masscan<br/>(live IPv4 discovery)"] --> I["ips.txt<br/>work queue"]
    I --> S["Kitsune service scanners"]
    S --> R["results.txt<br/>live findings"]
    S --> D["scanned.db<br/>append-only ledger"]
    R --> U["Kitsune Share Browser<br/>-ui"]
    D --> U
    U --> B["Browse / preview<br/>FTP · SMB · rsync · NFS · DBs · caches"]
    U --> C["Copy jobs<br/>local mirror with progress"]
```

- **Static mode** consumes IPs/endpoints from `ips.txt`, scanning and removing entries as it goes.
- **Live mode (`-livescan`)** runs `masscan` across IPv4, keeps `ips.txt` stocked with pending
  entries, and feeds discovered endpoints into the same handlers.
- **Results** are written to `results.txt` and completed attempts to `scanned.db`. The ledger lets
  later runs skip already-enumerated endpoints, including across full-internet masscan sweeps.
- **The Share Browser** reads the results/ledger without starting a new scan, so you can inspect
  and download findings while discovery continues.

## Quick start

### Requirements

- Go **1.23+**
- Linux for live discovery (`-livescan`) plus [`masscan`](https://github.com/robertdavidgraham/masscan)
  on `PATH` with raw-socket privileges
- Optional helpers: `rsync` for recursive rsync module listings/transfers and `smbclient` as a
  null-session fallback for SMB share names
- No Node.js runtime is needed for the Share Browser

### Build

From the repository root:

```bash
go mod download
go test ./...
go build -o kitsune .
```

Build the companion binary from the same source (it is the same executable, named so `argv[0]`
selects UI mode by default):

```bash
go build -o kitsuneui .
```

### Give masscan raw-socket access once

```bash
sudo setcap cap_net_raw,cap_net_admin+ep "$(command -v masscan)"
```

Then run Kitsune without `sudo` (or use `sudo` if you have not granted capabilities).

## Usage

### Static scan

Create `ips.txt` with one IP or endpoint per line, then run:

```bash
./kitsune
```

Narrow the crawl with depth and extension filters:

```bash
./kitsune -include .pdf,.docx -exclude .tmp,.log -depth 5
```

> `ips.txt` is consumed in real time — scanned entries are removed. Keep a backup copy if you need
> to rerun the same list.

### Live discovery

```bash
./kitsune -livescan -services all -rate 100000
```

`-livescan` starts masscan in the background, parses open endpoints, fills `ips.txt` to 10,000
pending entries, and tops it up as entries complete. Pressing `p` pauses/resumes; `-` lets you
cancel active scans for an IP or endpoint; `Ctrl+C` stops both Kitsune and masscan.

### Multi-service scans and custom ports

```bash
./kitsune -livescan -services ftp,smb,rsync,redis,mongodb,elasticsearch
./kitsune -livescan -services ftp:2121,smb:1445,redis:6380
./kitsune -services nfs -depth 3
```

With multiple selected endpoints, `ips.txt` uses explicit `ip:port` lines. A bare IP maps to FTP/21
when FTP is selected, otherwise to the first selected service. FTP/21 retains the historical
bare-IP ledger key; other services use `ip:port`.

### Companion web UI: `kitsuneui`
<img width="1797" height="1031" alt="image" src="https://github.com/user-attachments/assets/03f9cfed-7eac-4b15-8994-ce15e084ff44" />


`kitsuneui` is the browser front-end for everything discovered in `results.txt` / `scanned.db`.
It is the same binary as `kitsune`: invoking it as `kitsuneui` selects UI mode automatically, or
pass `-ui` to `kitsune`.

```bash
go build -o kitsune .
go build -o kitsuneui .          # identical binary; argv[0] selects UI mode

./kitsuneui
# or: ./kitsune -ui
```

Keep `kitsune -livescan` running in another terminal for fresh targets, and press **Rescan** in the
UI to re-read `results.txt` / `scanned.db` without restarting the server.

Defaults:

- URL: `http://127.0.0.1:8080`
- Copy destination: `./kitsune-downloads`
- Discovered results: `./results.txt`
- Ledger: `./scanned.db`

Customize them:

```bash
./kitsune -ui \
  -ui-addr 127.0.0.1:8080 \
  -ui-dest /srv/kitsune-downloads \
  -ui-results results.txt \
  -db scanned.db
```

Open the URL in a browser. The source sidebar combines discovered scan results with the endpoint
ledger; use **Rescan** after new findings arrive, or **Add target** to connect manually.

> [!NOTE]
> The Share Browser has no built-in authentication. Keep `-ui-addr` on loopback (the default) and
> do not expose it to untrusted networks. Manual credentials are held only in server memory for
> the current session.

## Companion UI capabilities

- **Provider-aware browsing** — tailored views for files, shares/exports, databases, and caches,
  with provider icons and source labels.
- **Source registry** — sources are auto-loaded from service artifacts (`ftp` raw paths,
  `smb://`, `rsync://`, `nfs://`, `elasticsearch://`, `couchdb://`, `mongodb://`, `redis://`,
  `memcached://`) plus ledger endpoints. Results-confirmed hosts appear first; ledger-only
  endpoints are behind a toggle so thousands of scan attempts do not flood the sidebar.
- **Manual targets** — use **Add target** to supply service, host, port, and optional
  user/password/label; useful for authenticated SMB/FTP/rsync or hosts not in the ledger. Manual
  targets live in server memory for the session.
- **Full file tree** — FTP roots, SMB shares, rsync modules, and NFSv3 exports expose their tree
  regardless of the scanner's `-depth` / `-exclude` settings. Breadcrumbs, per-folder filtering,
  and lazy page loading keep large shares manageable.
- **Preview and download** — click a file/document for JSON/text, images, audio/video, or a PDF
  iframe; binary files fall back to download/copy. Browser downloads stream through `/api/raw`
  with `Content-Disposition: attachment`; copy-to-disk is the bulk path.
- **Copy to disk** — single rows, **Copy current folder**, and **Copy all** per share copy data
  server-side to `-ui-dest` using atomic `.part` → rename writes. The job panel shows files,
  bytes, current path, per-file errors, a cancel button, and a copyable destination path. DB docs
  are written as pretty JSON (`<id>.json`), Redis keys as `key.json` (type, TTL, value), and
  Memcached values as raw bytes.
- **Document/key viewers** — MongoDB documents include ObjectId/numeric/string `_id` handling
  and count-backed pagination; Redis supports `GET`/`HGETALL`/`LRANGE`/`SMEMBERS`/`ZRANGE`/`XRANGE`
  plus TTL; Elasticsearch and CouchDB documents render as readable JSON.

### UI backend coverage

| UI source | Backend | What is shown / copied |
|---|---|---|
| FTP | `goftp` anonymous or supplied credentials | Full directory tree, byte-exact files |
| SMB | `go-smb2` guest/anonymous or supplied credentials | Shares (`IPC$` hidden) + recursive tree |
| rsync | raw `#list` + local `rsync` client | Modules → dirs/files; direct rsync transfer for Copy; `RSYNC_PASSWORD` if supplied |
| NFS | pure-Go ONC-RPC (AUTH_SYS): portmap → MOUNT → LOOKUP/READDIRPLUS/READ/GETATTR | NFSv3 exports + full tree + streaming reads; NFSv4-only servers without rpcbind/mountd show a clear error |
| Elasticsearch | HTTP `_cat/indices`, paged `_search`, `_doc` | Indices → paged docs (`_id`), pretty JSON |
| CouchDB | HTTP `_all_dbs`, paged `_all_docs`, doc GET | Databases → doc IDs → full JSON docs |
| MongoDB | OP_MSG `listDatabases`/`listCollections`/`find`/`count` | `db.collection` shares → paged docs |
| Redis | RESP `INFO`/`SCAN`/`TYPE` + value commands + TTL | `dbN` → paged keys → `{key,type,ttl_seconds,value}` JSON |
| Memcached | text protocol metadump/cachedump + `get` | Keys → raw value bytes |

Source discovery and manual targets need no config file. Browsing is read-only toward remote
services; the only writes are local files under `-ui-dest` (never to `results.txt` or
`scanned.db`).

### Scriptable UI API

The embedded UI is also usable with `curl`: `/api/config`, `/api/sources`, `/api/shares`,
`/api/list`, `/api/raw`, `/api/copy`, `/api/jobs`, and `/api/jobs/cancel`. The browser app is a
single `web/index.html` + `web/app.js` + `web/style.css`, with no CDN assets or Node build step.

## Supported services

`-services` accepts a comma-separated list, aliases, `all`, or `name:port` overrides. Default is
`ftp`, preserving the original behavior.

| Service | Default port | Scanner | Share Browser |
|---|---:|---|---|
| `ftp` | 21/tcp | Anonymous recursive file crawl (depth/include/exclude, 8,000-result cap) | Browse and copy files |
| `smb` | 445/tcp | Guest/anonymous SMB2 share names, then recursive files on mountable shares | Browse and copy shares/files |
| `rsync` | 873/tcp | Module names/comments; recursive file list with the `rsync` client | Browse and copy modules/files |
| `nfs` | 2049/tcp | NFSv3 export list via rpcbind/mountd; NFSv4/v3 fingerprinting | Browse NFSv3 exports and files |
| `redis` | 6379/tcp | Unauthenticated `INFO` summary + keys via non-blocking `SCAN` | Browse databases, keys, values |
| `memcached` | 11211/tcp | Version/stats + keys via `lru_crawler metadump` or `stats cachedump` | Browse keys and values |
| `mongodb` | 27017/tcp | Unauthenticated `listDatabases` + `listCollections` | Browse collections and documents |
| `elasticsearch` | 9200/tcp | Cluster version + indices with docs/size/status | Browse indices and documents |
| `couchdb` | 5984/tcp | Databases + document IDs | Browse databases and documents |
| `mysql` | 3306/tcp | Server version; databases when `root` has an empty password | — |
| `docker` | 2375/tcp | Unauthenticated Engine API: version + containers | — |
| `vnc` | 5900/tcp | RFB version, security types, desktop name when None auth is offered | — |
| `zookeeper` | 2181/tcp | `srvr`/`envi`/`ruok` summary: version, mode, connections | — |

All scanners are read-only and bounded by the same 8,000-result-per-endpoint cap. Non-FTP results
use self-describing `scheme://ip:port/...` artifact URLs.

## Core scanner features

- **Progressive IP queue** — `ips.txt` entries are removed as they complete, preventing duplicate
  scans; pause/resume and manual removal work during active runs.
- **Scanned-endpoint ledger (`scanned.db`)** — append-only, plain text, and safe to inspect. It
  records completed endpoints so future runs skip them; interrupted in-flight scans are retried.
  `#` comments and CIDR ranges (for example `10.0.0.0/8`) skip entire networks.
- **Live global discovery** — masscan integration, configurable packet rate, 10,000-entry queue
  target, and live status output.
- **Depth and extension controls** — `-depth`, `-include`, and `-exclude` for FTP/SMB/rsync file
  crawling.
- **Robust protocol handling** — malformed replies are recovered per endpoint instead of crashing
  the scanner; the problematic endpoint is logged and marked scanned.
- **Multi-service endpoint addressing** — `ip:port` lines, custom ports, and explicit service
  selection; bare-IP compatibility is retained for FTP/21.
- **Real-time reporting** — `results.txt` plus terminal output as findings arrive.

## Flags

| Flag | Default | Description |
|---|---|---|
| `-ips FILE` | `ips.txt` | IP/endpoint work queue |
| `-services LIST` | `ftp` | Comma list, aliases, `all`, or `name:port`; available services listed above |
| `-livescan` | `false` | Run background masscan discovery and keep `ips.txt` stocked |
| `-rate PPS` | `100000` | masscan packet rate for `-livescan` |
| `-depth N` | `3` | Maximum crawl depth for FTP/SMB/rsync |
| `-include EXT,...` | empty | Extensions to include for FTP/SMB/rsync |
| `-exclude EXT,...` | empty | Extensions to exclude for FTP/SMB/rsync |
| `-db FILE` | `scanned.db` | Ledger file; empty string disables it; also read by `-ui` |
| `-ui` | auto for `kitsuneui` | Launch the Share Browser |
| `-ui-addr ADDR` | `127.0.0.1:8080` | Share Browser listen address |
| `-ui-dest DIR` | `kitsune-downloads` | Local root for UI copy jobs |
| `-ui-results FILE` | `results.txt` | Results file scanned by the UI for discovered sources |

## Testing

```bash
go test ./...
```

The 30-test suite covers service handlers with mock servers, service selection/endpoint keys,
ledger semantics, masscan parsing, malformed-reply recovery, UI source discovery/manual targets,
the Elasticsearch/CouchDB/MongoDB/Redis/Memcached/NFS UI backends, copy jobs, and safe local path
joining. No live internet targets are required.

## Security and legal

- Kitsune only **reads** exposed service data. It does not modify or delete remote data.
- The Share Browser's **Copy** action writes only to the local `-ui-dest` directory.
- The Share Browser is unauthenticated and defaults to loopback; changing `-ui-addr` to a public
  interface exposes every discovered source and any manually supplied credentials to that network.
- `results.txt`, `scanned.db`, and downloaded copies may contain sensitive information. Protect
  them with appropriate filesystem permissions and retention policies.
- Scanning or accessing systems without authorization may be illegal. Use Kitsune only within an
  authorized scope.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2025-2600 synaptictheft.
