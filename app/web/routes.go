package web

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

var apiRouteMethods = map[string]string{
	"/api/session":              http.MethodGet,
	"/api/status":               http.MethodGet,
	"/api/logout":               http.MethodPost,
	"/api/read":                 http.MethodPost,
	"/api/search":               http.MethodPost,
	"/api/proposal-accept":      http.MethodPost,
	"/api/proposal-disposition": http.MethodPost,
	"/api/negative-revision":    http.MethodPost,
	"/api/negative-review":      http.MethodPost,
	"/api/procedure-suspend":    http.MethodPost,
	"/api/proposal-correction":  http.MethodPost,
	"/api/proposal-creation":    http.MethodPost,
	"/api/session-import-admin": http.MethodPost,
	"/api/repository-access":    http.MethodPost,
	"/api/forget-object":        http.MethodPost,
	"/api/wake-memory":          http.MethodPost,
	"/api/purge-repository":     http.MethodPost,
	"/api/maintenance-job":      http.MethodPost,
	"/api/config-precheck":      http.MethodPost,
	"/api/config-write":         http.MethodPost,
	"/api/config-reload":        http.MethodPost,
	"/api/export":               http.MethodPost,
	"/api/export-download":      http.MethodPost,
	"/api/host-check":           http.MethodPost,
	"/api/trigger-deep-dream":   http.MethodPost,
}

func isSlowRoute(path string) bool {
	return path == "/api/export" || path == "/api/export-download" || path == "/api/host-check"
}

// requestTargetPath returns the percent-encoded request path so RFC 3986
// reserved delimiters (such as %2F) are never decoded into route separators,
// while rejecting encoded slashes, backslashes, or NUL bytes in the path and
// preserving legitimate percent-encoded query strings.
func requestTargetPath(r *http.Request) (string, bool) {
	if r.URL == nil {
		return "", false
	}
	if hasForbiddenEncodedPathBytes(r.URL.RawPath) ||
		hasForbiddenEncodedPathBytes(rawRequestURIPath(r.RequestURI)) {
		return "", false
	}
	urlPath := r.URL.EscapedPath()
	if hasForbiddenEncodedPathBytes(urlPath) {
		return "", false
	}
	return urlPath, true
}

func rawRequestURIPath(requestURI string) string {
	if requestURI == "" {
		return ""
	}
	if i := strings.IndexAny(requestURI, "?#"); i >= 0 {
		requestURI = requestURI[:i]
	}
	if !strings.HasPrefix(requestURI, "/") {
		if idx := strings.Index(requestURI, "://"); idx >= 0 {
			rest := requestURI[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				return rest[slash:]
			}
			return ""
		}
	}
	return requestURI
}

func hasForbiddenEncodedPathBytes(p string) bool {
	for i := 0; i+2 < len(p); i++ {
		if p[i] != '%' {
			continue
		}
		hi, lo := p[i+1], p[i+2]
		if (hi == '2' && (lo == 'f' || lo == 'F')) ||
			(hi == '5' && (lo == 'c' || lo == 'C')) ||
			(hi == '0' && lo == '0') {
			return true
		}
	}
	return false
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	applySecurityHeaders(w.Header())

	if !validateHeaders(r) {
		writeJSONError(w, http.StatusBadRequest, "invalid_headers")
		return
	}

	if !s.allowedHost(r.Host) {
		writeJSONError(w, http.StatusForbidden, "wrong_origin")
		return
	}
	expectedOrigin := "http://" + r.Host
	if !validateOriginAndReferer(r, expectedOrigin) {
		writeJSONError(w, http.StatusForbidden, "wrong_origin")
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeStatusOnly(w, http.StatusMethodNotAllowed)
		return
	}

	urlPath, ok := requestTargetPath(r)
	if !ok {
		writeStatusOnly(w, http.StatusNotFound)
		return
	}

	timeout := ordinaryTimeout
	if isSlowRoute(urlPath) {
		timeout = slowTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	r = r.WithContext(ctx)

	if r.Method == http.MethodGet && urlPath == "/" {
		htmlStr, err := s.renderTemplate("index.html", IndexPageData{SearchForm: buildSearchFormData()})
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "render_error")
			return
		}
		applySecurityHeaders(w.Header())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(htmlStr))
		return
	}
	if r.Method == http.MethodGet {
		if data, contentType, ok := readStaticAsset(urlPath); ok {
			applySecurityHeaders(w.Header())
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
			return
		}
	}

	if !strings.HasPrefix(urlPath, "/api/") {
		writeStatusOnly(w, http.StatusNotFound)
		return
	}
	if r.Header.Get("X-EverTrace-Web") != "1" {
		writeJSONError(w, http.StatusForbidden, "web_header_required")
		return
	}

	expectedMethod, known := apiRouteMethods[urlPath]
	if !known {
		writeStatusOnly(w, http.StatusNotFound)
		return
	}
	if r.Method != expectedMethod {
		writeStatusOnly(w, http.StatusMethodNotAllowed)
		return
	}

	var payload map[string]any
	if r.Method == http.MethodPost {
		if r.Header.Get("Origin") != expectedOrigin || r.Header.Get("Content-Type") != "application/json" {
			writeJSONError(w, http.StatusForbidden, "invalid_post")
			return
		}
		bodyLimit := int64(ordinaryBodyLimit)
		switch urlPath {
		case "/api/search":
			bodyLimit = searchBodyLimit
		case "/api/config-write", "/api/config-precheck":
			bodyLimit = configBodyLimit
		case "/api/export":
			bodyLimit = exportBodyLimit
		case "/api/proposal-creation", "/api/proposal-correction", "/api/proposal-accept", "/api/read":
			bodyLimit = editBodyLimit
		}
		rawBody, err := readBoundedBody(r, bodyLimit)
		if err != nil {
			if errors.Is(err, errBodyTooLarge) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large")
				return
			}
			writeJSONError(w, http.StatusBadRequest, "invalid_body")
			return
		}
		payload, err = decodeStrictJSONObject(rawBody)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_body")
			return
		}
		if len(rawBody) > ordinaryBodyLimit &&
			urlPath != "/api/config-write" && urlPath != "/api/config-precheck" &&
			urlPath != "/api/export" && urlPath != "/api/search" {
			kindStr, _ := payload["kind"].(string)
			_, hasAtomEdit := payload["atom_edit"]
			_, hasProcEdit := payload["procedure_edit"]
			if (urlPath == "/api/read" && kindStr != "proposal_atom_edit" && kindStr != "proposal_procedure_edit") ||
				(urlPath == "/api/proposal-accept" && !hasAtomEdit && !hasProcEdit) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large")
				return
			}
		}
	}

	if urlPath == "/api/session" {
		sess := s.authenticate(r, true)
		if sess == nil {
			var err error
			sess, err = s.getOrCreateSession(r)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "session_error")
				return
			}
		}
		http.SetCookie(w, &http.Cookie{
			Name:     s.cookieName(),
			Value:    sess.token,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		writeJSON(w, http.StatusOK, map[string]string{"csrf": sess.csrf})
		return
	}

	current := s.authenticate(r, true)
	if current == nil {
		writeJSONError(w, http.StatusUnauthorized, "session_expired")
		return
	}

	if r.Method == http.MethodPost {
		gotCSRF := r.Header.Get("X-EverTrace-CSRF")
		if subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(current.csrf)) != 1 {
			writeJSONError(w, http.StatusForbidden, "csrf_required")
			return
		}
	}

	if urlPath == "/api/logout" {
		if len(payload) > 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid_body")
			return
		}
		s.destroySession()
		http.SetCookie(w, &http.Cookie{
			Name:     s.cookieName(),
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		writeJSON(w, http.StatusOK, map[string]bool{"closed": true})
		return
	}

	if urlPath == "/api/export-download" {
		s.handleExportDownload(w, r, current, payload)
		return
	}

	status, resp, err := s.dispatchAPI(ctx, urlPath, payload)
	if ctx.Err() == context.DeadlineExceeded {
		writeJSONError(w, http.StatusGatewayTimeout, "read_deadline")
		return
	}
	if err != nil {
		httpStatus, errCode := mapDomainError(err)
		writeJSONError(w, httpStatus, errCode)
		return
	}

	if !s.sessionStillActive(r, current) {
		writeJSONError(w, http.StatusUnauthorized, "session_expired")
		return
	}

	writeJSON(w, status, resp)
}

func (s *Server) dispatchAPI(ctx context.Context, urlPath string, payload map[string]any) (int, any, error) {
	switch urlPath {
	case "/api/status":
		if s.healthStatus != nil {
			mode, cfgHash, err := s.healthStatus(ctx)
			if err != nil {
				return 0, nil, err
			}
			return http.StatusOK, map[string]string{"mode": mode, "config_hash": cfgHash}, nil
		}
		return http.StatusOK, map[string]string{"mode": "normal", "config_hash": s.activeConfigHash()}, nil

	case "/api/read":
		return s.dispatchRead(ctx, payload)

	case "/api/search":
		res, err := s.handleSearch(ctx, payload)
		return http.StatusOK, res, err

	case "/api/proposal-accept":
		res, err := s.handleProposalAccept(ctx, payload)
		return http.StatusOK, res, err

	case "/api/proposal-disposition":
		res, err := s.handleProposalDisposition(ctx, payload)
		return http.StatusOK, res, err

	case "/api/negative-revision":
		res, err := s.handleNegativeRevision(ctx, payload)
		return http.StatusOK, res, err

	case "/api/negative-review":
		res, err := s.handleNegativeReview(ctx, payload)
		return http.StatusOK, res, err

	case "/api/procedure-suspend":
		res, err := s.handleProcedureSuspend(ctx, payload)
		return http.StatusOK, res, err

	case "/api/proposal-correction":
		res, err := s.handleProposalCorrection(ctx, payload)
		return http.StatusOK, res, err

	case "/api/proposal-creation":
		res, err := s.handleProposalCreation(ctx, payload)
		return http.StatusOK, res, err

	case "/api/session-import-admin":
		status, res := s.handleSessionImportAdmin(ctx, payload)
		return status, res, nil

	case "/api/repository-access":
		status, res := s.handleRepositoryAccess(ctx, payload)
		return status, res, nil

	case "/api/forget-object":
		status, res := s.handleForgetObject(ctx, payload)
		return status, res, nil

	case "/api/wake-memory":
		status, res := s.handleWakeMemory(ctx, payload)
		return status, res, nil

	case "/api/purge-repository":
		status, res := s.handlePurgeRepository(ctx, payload)
		return status, res, nil

	case "/api/maintenance-job":
		status, res := s.handleMaintenanceJob(ctx, payload)
		return status, res, nil

	case "/api/config-precheck":
		res, err := s.handleConfigPrecheck(payload)
		return http.StatusOK, res, err

	case "/api/config-write":
		status, res := s.handleConfigWrite(ctx, payload)
		return status, res, nil

	case "/api/config-reload":
		status, res := s.handleConfigReload(ctx, payload)
		return status, res, nil

	case "/api/export":
		res, err := s.handleExport(ctx, payload)
		return http.StatusOK, res, err

	case "/api/host-check":
		res, err := s.handleHostCheck(ctx, payload)
		return http.StatusOK, res, err

	case "/api/trigger-deep-dream":
		status, res := s.handleTriggerDeepDream(ctx, payload)
		return status, res, nil

	default:
		return http.StatusBadRequest, map[string]string{"error": "read_unavailable"}, nil
	}
}

func (s *Server) dispatchRead(ctx context.Context, payload map[string]any) (int, any, error) {
	kind, _ := payload["kind"].(string)
	switch kind {
	case "list":
		res, err := s.handleReadList(ctx, payload)
		return http.StatusOK, res, err
	case "overview":
		res, err := s.handleReadOverview(ctx, payload)
		return http.StatusOK, res, err
	case "jobs":
		res, err := s.handleReadJobs(ctx, payload)
		return http.StatusOK, res, err
	case "job":
		res, err := s.handleReadJob(ctx, payload)
		return http.StatusOK, res, err
	case "inbox":
		res, err := s.handleReadInbox(ctx, payload)
		return http.StatusOK, res, err
	case "source_archive":
		res, err := s.handleReadSourceArchive(ctx, payload)
		return http.StatusOK, res, err
	case "source_catalog":
		res, err := s.handleReadSourceCatalog(ctx, payload)
		return http.StatusOK, res, err
	case "session_episodes":
		res, err := s.handleReadSessionEpisodes(ctx, payload)
		return http.StatusOK, res, err
	case "scopes":
		res, err := s.handleReadScopes(ctx, payload)
		return http.StatusOK, res, err
	case "content":
		res, err := s.handleReadContent(ctx, payload)
		return http.StatusOK, res, err
	case "sources":
		res, err := s.handleReadSources(ctx, payload)
		return http.StatusOK, res, err
	case "revisions":
		res, err := s.handleReadRevisions(ctx, payload)
		return http.StatusOK, res, err
	case "proposal_confirmation":
		res, err := s.handleReadProposalConfirmation(ctx, payload)
		return http.StatusOK, res, err
	case "proposal_creation_form":
		res, err := s.handleReadProposalCreationForm(ctx, payload)
		return http.StatusOK, res, err
	case "proposal_atom_edit", "proposal_procedure_edit":
		res, err := s.handleReadProposalEdit(ctx, kind, payload)
		return http.StatusOK, res, err
	case "detail":
		res, err := s.handleReadDetail(ctx, payload)
		return http.StatusOK, res, err
	case "system_diagnostics":
		res, err := s.handleReadSystemDiagnostics(ctx, payload)
		return http.StatusOK, res, err
	case "forget_preview":
		res, err := s.handleReadForgetPreview(ctx, payload)
		return http.StatusOK, res, err
	case "purge_preview":
		res, err := s.handleReadPurgePreview(ctx, payload)
		return http.StatusOK, res, err
	default:
		return http.StatusBadRequest, map[string]string{"error": "read_unavailable"}, nil
	}
}

func (s *Server) handleExportDownload(w http.ResponseWriter, r *http.Request, current *webSession, payload map[string]any) {
	if !hasExactKeys(payload, "export_id", "file_name") {
		writeJSONError(w, http.StatusBadRequest, "invalid_input")
		return
	}
	exportID, ok1 := payload["export_id"].(string)
	fileName, ok2 := payload["file_name"].(string)
	if !ok1 || !ok2 {
		writeJSONError(w, http.StatusBadRequest, "invalid_input")
		return
	}
	sessionActive := func() bool {
		return s.sessionStillActive(r, current)
	}
	stream, err := s.ops.OpenExportDownloadStream(r.Context(), exportID, fileName, sessionActive)
	if err != nil {
		if !sessionActive() {
			writeJSONError(w, http.StatusUnauthorized, "session_expired")
			return
		}
		status, code := mapDomainError(err)
		writeJSONError(w, status, code)
		return
	}
	if !sessionActive() {
		writeJSONError(w, http.StatusUnauthorized, "session_expired")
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
