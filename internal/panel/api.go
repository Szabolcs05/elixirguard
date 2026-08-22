package panel

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/mc"
	"github.com/Szabolcs05/elixirguard/internal/proxy"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// maxConfigBytes bounds a configuration document the panel will accept.
const maxConfigBytes = 1 << 20

// Overview is the dashboard's headline payload.
type Overview struct {
	Uptime      string                `json:"uptime"`
	UptimeSecs  float64               `json:"uptime_seconds"`
	Totals      stats.CounterSnapshot `json:"totals"`
	Routes      []proxy.RouteStatus   `json:"routes"`
	Online      int                   `json:"online"`
	UDPSessions int                   `json:"udp_sessions"`
	Editions    map[string]uint64     `json:"editions"`
	Series      []stats.Bucket        `json:"series"`

	// DroppedEvents counts detail discarded because the statistics queue was
	// full. It is surfaced rather than hidden so a reader can tell a quiet
	// period from a period where the panel stopped keeping up.
	DroppedEvents uint64 `json:"dropped_events"`

	// DropReasons lists every reason in a stable order, so a chart can render
	// consistent series before any drop has happened.
	DropReasons []string `json:"drop_reasons"`

	// FailedRoutes are configured routes that could not start. They are
	// reported rather than omitted: a route that silently vanished is much
	// harder to notice than one shown with its error.
	FailedRoutes []proxy.RouteFailure `json:"failed_routes"`
}

// overview assembles the headline payload.
func (s *Server) overview(seriesSeconds int) Overview {
	c := s.deps.Collector
	uptime := c.Uptime()

	return Overview{
		Uptime:        uptime.Round(time.Second).String(),
		UptimeSecs:    uptime.Seconds(),
		Totals:        c.Counters.Totals(),
		Routes:        s.deps.Proxy.Status(),
		Online:        len(c.Online()),
		UDPSessions:   s.deps.Proxy.Sessions(),
		Editions:      c.Editions(),
		Series:        c.Series(seriesSeconds),
		DroppedEvents: c.Dropped(),
		DropReasons:   stats.ReasonNames(),
		FailedRoutes:  s.deps.Proxy.Failed(),
	}
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.overview(intParam(r, "seconds", 120)))
}

func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.deps.Proxy.Status())
}

func (s *Server) handleVersions(w http.ResponseWriter, r *http.Request) {
	// Java protocol numbers resolve to release names; Bedrock ones are RakNet
	// version numbers, which the collector already labelled as such when the
	// event was recorded.
	writeJSON(w, http.StatusOK, s.deps.Collector.Versions(mc.JavaVersion))
}

func (s *Server) handlePlayers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.deps.Collector.Online())
}

func (s *Server) handleRecent(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.deps.Collector.Recent(intParam(r, "limit", 100)))
}

func (s *Server) handleSeries(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.deps.Collector.Series(intParam(r, "seconds", 300)))
}

// handleHistory serves rolled-up history from the database.
//
// The bucket width is derived from the range rather than accepted from the
// caller: a month at minute resolution is tens of thousands of points, which
// no chart can render meaningfully and no browser should have to parse.
func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	if !s.deps.Collector.HasStore() {
		// Saying so beats returning an empty array, which looks like "nothing
		// happened" rather than "nothing is being recorded".
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled": false,
			"detail":  "no history database is configured; set stats.db_path to keep history across restarts",
			"rows":    []any{},
		})
		return
	}

	hours := intParam(r, "hours", 24)
	if hours > 24*365 {
		hours = 24 * 365
	}
	to := time.Now()
	from := to.Add(-time.Duration(hours) * time.Hour)

	bucket := time.Minute
	switch {
	case hours > 24*7:
		bucket = 6 * time.Hour
	case hours > 24:
		bucket = time.Hour
	case hours > 6:
		bucket = 10 * time.Minute
	}

	rows, err := s.deps.Collector.History(r.Context(), from, to, bucket)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read history: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":        true,
		"from":           from,
		"to":             to,
		"bucket_seconds": int(bucket / time.Second),
		"rows":           rows,
	})
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	limit := intParam(r, "limit", 10)
	writeJSON(w, http.StatusOK, map[string]any{
		"hosts":   s.deps.Collector.TopHosts(limit),
		"players": s.deps.Collector.TopNames(limit),
	})
}

// liveInterval is how often the live stream pushes a snapshot. One second
// matches the collector's own bucket resolution; pushing faster would send the
// same numbers twice.
const liveInterval = time.Second

// handleLive streams overview snapshots as server-sent events.
//
// SSE rather than a WebSocket: the traffic is one-way, it survives an ordinary
// reverse proxy without an upgrade dance, and the browser reconnects on its
// own if the stream drops.
func (s *Server) handleLive(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming is not supported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	// Tell any reverse proxy in front not to buffer, or events arrive in
	// clumps instead of as they happen.
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	t := time.NewTicker(liveInterval)
	defer t.Stop()

	enc := json.NewEncoder(w)
	send := func() bool {
		if _, err := io.WriteString(w, "data: "); err != nil {
			return false
		}
		if err := enc.Encode(s.overview(120)); err != nil {
			return false
		}
		if _, err := io.WriteString(w, "\n"); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	if !send() {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
			if !send() {
				return
			}
		}
	}
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	body, err := os.ReadFile(s.deps.ConfigPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the config file: "+err.Error())
		return
	}
	// The parsed form travels alongside the text so the panel can render a
	// field per setting without teaching the browser to read YAML. It is the
	// lenient parse: a file with one bad route must still be openable in the
	// editor that would let you fix it.
	out := map[string]any{
		"path": s.deps.ConfigPath,
		"yaml": string(body),
	}
	if cfg, err := config.ParseLenient(body); err == nil {
		out["config"] = cfg
		problems := cfg.Problems()
		msgs := make([]string, 0, len(problems))
		for _, p := range problems {
			msgs = append(msgs, p.Error())
		}
		out["problems"] = msgs
	} else {
		// Still serve the text: the form cannot render, but the raw editor is
		// exactly what someone with an unparseable file needs.
		out["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

type patchConfigRequest struct {
	Edits []config.Edit `json:"edits"`
}

// handlePatchConfig applies individual field edits from the panel's form.
//
// It exists rather than having the form rebuild the document because the file
// is hand-maintained and its comments carry most of what an operator knows
// about their own setup. Sending back a re-serialised document would delete
// every one of them; ApplyEdits changes only the value text on the lines it
// touches.
//
// The safety order is the same as a whole-file save, and for the same reasons:
// apply, then parse, and only write once the result is known to be a
// configuration the proxy could actually start from.
func (s *Server) handlePatchConfig(w http.ResponseWriter, r *http.Request) {
	var req patchConfigRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(req.Edits) == 0 {
		writeError(w, http.StatusBadRequest, "no changes were sent")
		return
	}

	body, err := os.ReadFile(s.deps.ConfigPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the config file: "+err.Error())
		return
	}

	next, err := config.ApplyEdits(body, req.Edits)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := config.Parse(next); err != nil {
		writeError(w, http.StatusBadRequest, "that change would not be a valid configuration: "+err.Error())
		return
	}
	if err := writeFileAtomically(s.deps.ConfigPath, next); err != nil {
		writeError(w, http.StatusInternalServerError, "could not write the config file: "+err.Error())
		return
	}
	s.applyAndReport(w)
}

// applyAndReport reloads and describes the outcome, shared by both save paths.
func (s *Server) applyAndReport(w http.ResponseWriter) {
	if err := s.deps.Reload(); err != nil {
		writeJSON(w, http.StatusAccepted, map[string]string{
			"status": "saved",
			"detail": "Saved, and everything that can apply live has. " + err.Error() +
				" — run: systemctl restart elixirguard",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "applied"})
}

type putConfigRequest struct {
	YAML string `json:"yaml"`
}

// handlePutConfig validates, writes and applies a new configuration.
//
// The order matters. Parsing first means a document that would not start the
// proxy never reaches disk. Applying before reporting success means the
// administrator learns immediately if the change needs a restart, rather than
// discovering it at the next one.
func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var req putConfigRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}

	if _, err := config.Parse([]byte(req.YAML)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := writeFileAtomically(s.deps.ConfigPath, []byte(req.YAML)); err != nil {
		writeError(w, http.StatusInternalServerError, "could not write the config file: "+err.Error())
		return
	}

	// The file on disk is the new one and it is valid, so a reload that
	// reports a restart is still a successful save; applyAndReport says which
	// happened rather than implying the save failed.
	s.applyAndReport(w)
}

// writeFileAtomically writes through a temporary file and a rename.
//
// A partial write would leave the proxy unable to start at all, which is a far
// worse outcome than a rejected edit — so the file is only ever replaced whole.
func writeFileAtomically(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".elixirguard-config-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeds

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	// Preserve the original file's permissions, so a config readable only by
	// the service user does not become world-readable on save.
	if info, err := os.Stat(path); err == nil {
		if err := os.Chmod(tmpName, info.Mode().Perm()); err != nil {
			return err
		}
	} else if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}

	return os.Rename(tmpName, path)
}

// intParam reads a bounded integer query parameter.
func intParam(r *http.Request, name string, def int) int {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// readJSON decodes a bounded request body.
func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxConfigBytes))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// writeJSON sends a JSON response.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// The panel serves its own JSON to its own page; nothing here is meant to
	// be embedded or sniffed as another type.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(v); err != nil {
		// The status line is already sent, so this can only be logged.
		_ = err
	}
}

// writeError sends a JSON error body.
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
