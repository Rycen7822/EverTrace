package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	serveAsset := func(assetPath string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			data, ct, ok := readStaticAsset(assetPath)
			if !ok {
				http.NotFound(w, r)
				return
			}
			applySecurityHeaders(w.Header())
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		}
	}
	mux.HandleFunc("GET /{$}", serveAsset("/"))
	mux.HandleFunc("GET /app.js", serveAsset("/app.js"))
	mux.HandleFunc("GET /styles.css", serveAsset("/styles.css"))
	mux.HandleFunc("GET /favicon.svg", serveAsset("/favicon.svg"))

	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("POST /api/read", s.handlePostRaw(s.dispatchRead))
	mux.HandleFunc("POST /api/search", s.handlePostRaw(s.handleSearch))
	mux.HandleFunc("POST /api/proposal-accept", s.handlePostRaw(s.handleProposalAccept))
	mux.HandleFunc("POST /api/proposal-disposition", s.handlePostRaw(s.handleProposalDisposition))
	mux.HandleFunc("POST /api/procedure-suspend", s.handlePostRaw(s.handleProcedureSuspend))
	mux.HandleFunc("POST /api/proposal-correction", s.handlePostRaw(s.handleProposalCorrection))
	mux.HandleFunc("POST /api/proposal-creation", s.handlePostRaw(s.handleProposalCreation))
	mux.HandleFunc("POST /api/session-import-admin", s.handlePostStatus(s.handleSessionImportAdmin))
	mux.HandleFunc("POST /api/repository-access", s.handlePostStatus(s.handleRepositoryAccess))
	mux.HandleFunc("POST /api/forget-object", s.handlePostStatus(s.handleForgetObject))
	mux.HandleFunc("POST /api/wake-memory", s.handlePostStatus(s.handleWakeMemory))
	mux.HandleFunc("POST /api/purge-repository", s.handlePostStatus(s.handlePurgeRepository))
	mux.HandleFunc("POST /api/maintenance-job", s.handlePostStatus(s.handleMaintenanceJob))
	mux.HandleFunc("POST /api/config-precheck", s.handlePostRaw(func(_ context.Context, raw []byte) (any, error) {
		return s.handleConfigPrecheck(raw)
	}))
	mux.HandleFunc("POST /api/config-write", s.handlePostStatus(s.handleConfigWrite))
	mux.HandleFunc("POST /api/config-reload", s.handlePostStatus(s.handleConfigReload))
	mux.HandleFunc("POST /api/export", s.handlePostRaw(s.handleExport))
	mux.HandleFunc("POST /api/export-download", s.handleExportDownload)
	mux.HandleFunc("POST /api/trigger-deep-dream", s.handlePostStatus(s.handleTriggerDeepDream))
	return mux
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	applySecurityHeaders(w.Header())

	if !s.allowedHost(r.Host) {
		writeJSONError(w, http.StatusForbidden, "wrong_origin")
		return
	}
	expectedOrigin := "http://" + r.Host
	if !validateOriginAndFetchSite(r, expectedOrigin) {
		writeJSONError(w, http.StatusForbidden, "wrong_origin")
		return
	}
	if r.Method == http.MethodPost {
		ct := r.Header.Get("Content-Type")
		if r.Header.Get("Origin") != expectedOrigin || (ct != "application/json" && !strings.HasPrefix(ct, "application/json;")) {
			writeJSONError(w, http.StatusForbidden, "invalid_post")
			return
		}
	}

	timeout := ordinaryTimeout
	if r.URL.Path == "/api/export" || r.URL.Path == "/api/export-download" {
		timeout = slowTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	s.mux.ServeHTTP(w, r.WithContext(ctx))
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if s.healthStatus != nil {
		mode, cfgHash, err := s.healthStatus(r.Context())
		if err != nil {
			status, code := mapDomainError(err)
			writeJSONError(w, status, code)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"mode": mode, "config_hash": cfgHash})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"mode": "normal", "config_hash": s.activeConfigHash()})
}

func (s *Server) handlePostRaw(fn func(context.Context, []byte) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := readBoundedBody(w, r)
		if err != nil {
			if errors.Is(err, errBodyTooLarge) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large")
				return
			}
			writeJSONError(w, http.StatusBadRequest, "invalid_body")
			return
		}
		resp, err := fn(r.Context(), raw)
		if r.Context().Err() == context.DeadlineExceeded {
			writeJSONError(w, http.StatusGatewayTimeout, "read_deadline")
			return
		}
		if err != nil {
			status, code := mapDomainError(err)
			writeJSONError(w, status, code)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func (s *Server) handlePostStatus(fn func(context.Context, []byte) (int, any)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := readBoundedBody(w, r)
		if err != nil {
			if errors.Is(err, errBodyTooLarge) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large")
				return
			}
			writeJSONError(w, http.StatusBadRequest, "invalid_body")
			return
		}
		status, resp := fn(r.Context(), raw)
		if r.Context().Err() == context.DeadlineExceeded {
			writeJSONError(w, http.StatusGatewayTimeout, "read_deadline")
			return
		}
		writeJSON(w, status, resp)
	}
}

func (s *Server) dispatchRead(ctx context.Context, raw []byte) (any, error) {
	var env struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Kind == "" {
		return nil, errInvalidInput()
	}
	switch env.Kind {
	case "list":
		return s.handleReadList(ctx, raw)
	case "jobs":
		return s.handleReadJobs(ctx, raw)
	case "job":
		return s.handleReadJob(ctx, raw)
	case "inbox":
		return s.handleReadInbox(ctx, raw)
	case "source_archive":
		return s.handleReadSourceArchive(ctx, raw)
	case "source_catalog":
		return s.handleReadSourceCatalog(ctx, raw)
	case "session_episodes":
		return s.handleReadSessionEpisodes(ctx, raw)
	case "scopes":
		return s.handleReadScopes(ctx, raw)
	case "content":
		return s.handleReadContent(ctx, raw)
	case "sources":
		return s.handleReadSources(ctx, raw)
	case "revisions":
		return s.handleReadRevisions(ctx, raw)
	case "detail":
		return s.handleReadDetail(ctx, raw)
	case "system_diagnostics":
		return s.handleReadSystemDiagnostics(ctx, raw)
	case "forget_preview":
		return s.handleReadForgetPreview(ctx, raw)
	case "purge_preview":
		return s.handleReadPurgePreview(ctx, raw)
	default:
		return nil, modelReadUnavailable()
	}
}

func modelReadUnavailable() error {
	return errInvalidInput()
}

func (s *Server) handleExportDownload(w http.ResponseWriter, r *http.Request) {
	raw, err := readBoundedBody(w, r)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "invalid_body")
		return
	}
	var req struct {
		ExportID string `json:"export_id"`
		FileName string `json:"file_name"`
	}
	req, err = decodeStrictStruct[struct {
		ExportID string `json:"export_id"`
		FileName string `json:"file_name"`
	}](raw)
	if err != nil || req.ExportID == "" || req.FileName == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_input")
		return
	}
	active := func() bool { return r.Context().Err() == nil }
	stream, err := s.ops.OpenExportDownloadStream(r.Context(), req.ExportID, req.FileName, active)
	if err != nil {
		status, code := mapDomainError(err)
		writeJSONError(w, status, code)
		return
	}
	applySecurityHeaders(w.Header())
	w.Header().Set("Content-Type", stream.MediaType())
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, stream.FileName()))
	w.Header().Set("Content-Length", strconv.FormatUint(stream.TotalBytes(), 10))
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)
	for {
		chunk, done, err := stream.NextChunk(r.Context())
		if err != nil {
			return
		}
		if len(chunk) > 0 {
			if _, werr := w.Write(chunk); werr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if done {
			return
		}
	}
}
