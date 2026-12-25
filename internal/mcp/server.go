//go:build linux

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
	"unicode/utf8"

	"evertrace/internal/buildinfo"
	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

const (
	// maxStdioLineBytes caps a single JSON-RPC stdio input line to prevent OOM
	// while comfortably fitting a full 256-item batch of 4 KiB tool calls.
	maxStdioLineBytes = 16 * 1024 * 1024
)

type lifecycleState uint8

const (
	lifecycleAwaitInitialize lifecycleState = iota
	lifecycleAwaitInitialized
	lifecycleReady
)

// Options configures an MCP stdio server session.
type Options struct {
	SocketPath   string
	ClientCwd    string
	BuildVersion string
	FrameTimeout time.Duration
}

// Server serves line-delimited JSON-RPC 2.0 MCP frames over stdio, multiplexing
// tool calls onto a single lazily-opened persistent ClientKind::Mcp UDS socket.
type Server struct {
	socketPath   string
	clientCwd    string
	buildVersion string
	frameTimeout time.Duration

	lifecycle lifecycleState
	client    *ipc.LocalClient
	toolJSON  json.RawMessage
}

// NewServer creates a Server configured with opts.
func NewServer(opts Options) *Server {
	ver := opts.BuildVersion
	if ver == "" {
		ver = buildinfo.Version
	}
	timeout := opts.FrameTimeout
	if timeout <= 0 {
		timeout = FrameTimeout
	}
	toolJSON, err := ToolDefinitionJSON()
	if err != nil {
		panic("mcp: failed to marshal closed tool definition: " + err.Error())
	}
	return &Server{
		socketPath:   opts.SocketPath,
		clientCwd:    opts.ClientCwd,
		buildVersion: ver,
		frameTimeout: timeout,
		lifecycle:    lifecycleAwaitInitialize,
		toolJSON:     toolJSON,
	}
}

// Close closes any open persistent UDS daemon connection.
func (s *Server) Close() error {
	if s.client == nil {
		return nil
	}
	err := s.client.Close()
	s.client = nil
	return err
}

// RunStdio resolves config/socket/cwd and serves MCP JSON-RPC 2.0 on os.Stdin
// and os.Stdout until stdin reaches EOF or stdout fails.
func RunStdio(ctx context.Context, explicitConfig string, _ *HostLocator) error {
	// HostLocator deliberately remains only in real process argv so evertraced
	// can inspect /proc/<peer_pid>/cmdline via SO_PEERCRED; it is never sent on wire.
	socketPath, err := ResolveSocketPath(explicitConfig)
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	srv := NewServer(Options{
		SocketPath:   socketPath,
		ClientCwd:    cwd,
		BuildVersion: buildinfo.Version,
		FrameTimeout: FrameTimeout,
	})
	defer srv.Close()
	return srv.Serve(ctx, os.Stdin, os.Stdout)
}

// Serve reads line-delimited JSON-RPC 2.0 frames from in and writes pure
// JSON-RPC 2.0 lines to out. For every line that emits output, McpReturned
// acknowledgements are strictly transmitted over the same UDS connection ONLY
// AFTER out.Flush() succeeds.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	reader := bufio.NewReaderSize(in, 64*1024)
	writer := bufio.NewWriterSize(out, 64*1024)
	var (
		outBuf   bytes.Buffer
		returned []model.RequestID
	)
	outBuf.Grow(4096)

	for {
		line, eof, err := readBoundedLine(reader, maxStdioLineBytes)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				outBuf.Reset()
				writeErrorResponse(&outBuf, rawNullID, -32600, "invalid request")
				outBuf.WriteByte('\n')
				if _, wErr := writer.Write(outBuf.Bytes()); wErr != nil {
					return wErr
				}
				if fErr := writer.Flush(); fErr != nil {
					return fErr
				}
				continue
			}
			return err
		}
		if eof && len(line) == 0 {
			return nil
		}

		trimmed := trimLineEnding(line)
		if len(trimmed) > 0 {
			outBuf.Reset()
			returned = returned[:0]
			s.dispatchLine(ctx, trimmed, &returned, &outBuf)
			if outBuf.Len() > 0 {
				if _, wErr := writer.Write(outBuf.Bytes()); wErr != nil {
					// Output failed: NEVER send McpReturned.
					return wErr
				}
				if fErr := writer.Flush(); fErr != nil {
					// Flush failed (e.g. broken pipe / dead host): NEVER send McpReturned.
					return fErr
				}
				s.ackMcpReturns(ctx, returned)
			}
		}

		if eof {
			return nil
		}
	}
}

var errLineTooLong = errors.New("mcp: input line exceeds limit")

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(buf)+len(frag) > maxBytes {
				// Drain remainder of oversized line until newline or EOF.
				for errors.Is(err, bufio.ErrBufferFull) {
					_, err = r.ReadSlice('\n')
				}
				if err != nil && !errors.Is(err, io.EOF) {
					return nil, false, err
				}
				return nil, errors.Is(err, io.EOF), errLineTooLong
			}
			buf = append(buf, frag...)
		}
		if err == nil {
			return buf, false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return buf, true, nil
		}
		return nil, false, err
	}
}

func trimLineEnding(line []byte) []byte {
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	return line
}

func (s *Server) ackMcpReturns(ctx context.Context, returned []model.RequestID) {
	for _, reqID := range returned {
		if s.client == nil {
			break
		}
		resp, err := s.client.Call(ctx, model.NewRequestID(), ipc.Command{
			Kind:        ipc.CommandMcpReturned,
			McpReturned: &ipc.McpReturnedCommand{RequestID: reqID},
		})
		if err == nil && resp.Kind == ipc.ResponseMcpReturned {
			continue
		}
		if isWireError(err) {
			// A matched WireError leaves the UDS stream synchronized; continue
			// acknowledging remaining receipts in this batch on the same socket.
			continue
		}
		// Stdout is already delivered. Drop the broken UDS connection without
		// turning the already-flushed MCP response into an error.
		_ = s.client.Close()
		s.client = nil
		break
	}
}

func (s *Server) dropClient(returned *[]model.RequestID) {
	if s.client != nil {
		_ = s.client.Close()
		s.client = nil
	}
	if returned != nil {
		*returned = (*returned)[:0]
	}
}

func isWireError(err error) bool {
	if err == nil {
		return false
	}
	var we ipc.WireError
	if errors.As(err, &we) {
		return true
	}
	var wePtr *ipc.WireError
	return errors.As(err, &wePtr) && wePtr != nil
}

func shouldRetryStaleConn(action model.McpAction, err error) bool {
	if err == nil || isWireError(err) || errors.Is(err, ipc.ErrTimeout) || errors.Is(err, ipc.ErrFrameTimeout) {
		return false
	}
	// NotificationServerStopping surfaces as ErrUnexpectedMessage when an idle
	// daemon began shutting down before reading the command; reconnecting once
	// is safe for all actions (including add/organize).
	if errors.Is(err, ipc.ErrUnexpectedMessage) {
		return true
	}
	// If writing the request itself failed on a dead/closed UDS socket, the old
	// daemon never received the command, so reconnecting once is safe for every
	// action (including add/organize).
	if isWriteDisconnectError(err) {
		return true
	}
	// Read-side EOF/reset after a completed write could occur if the old daemon
	// died mid-flight; only retry read-only actions (search/get) to avoid
	// silently duplicating a mutating add/organize request.
	if action == model.McpActionSearch || action == model.McpActionGet {
		return isReadDisconnectError(err)
	}
	return false
}

func isWriteDisconnectError(err error) bool {
	if errors.Is(err, syscall.EPIPE) {
		return true
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "write" {
		return false
	}
	return errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ENOTCONN) ||
		errors.Is(err, syscall.ESHUTDOWN) ||
		errors.Is(err, net.ErrClosed)
}

func isReadDisconnectError(err error) bool {
	return errors.Is(err, ipc.ErrFrameClosed) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ENOTCONN) ||
		errors.Is(err, net.ErrClosed)
}

func (s *Server) dispatchLine(ctx context.Context, line []byte, returned *[]model.RequestID, out *bytes.Buffer) {
	kind, raw, ok := parseSingleJSONValue(line)
	if !ok {
		writeErrorResponse(out, rawNullID, -32700, "parse error")
		out.WriteByte('\n')
		return
	}
	if kind == '[' {
		s.dispatchBatch(ctx, raw, returned, out)
		return
	}
	before := out.Len()
	s.dispatchSingle(ctx, kind, raw, returned, out)
	if out.Len() > before {
		out.WriteByte('\n')
	}
}

func (s *Server) dispatchBatch(ctx context.Context, rawArray []byte, returned *[]model.RequestID, out *bytes.Buffer) {
	items, ok := splitJSONArray(rawArray)
	if !ok {
		writeErrorResponse(out, rawNullID, -32700, "parse error")
		out.WriteByte('\n')
		return
	}
	if len(items) == 0 {
		writeErrorResponse(out, rawNullID, -32600, "invalid request")
		out.WriteByte('\n')
		return
	}

	var (
		itemBuf bytes.Buffer
		count   int
	)
	for idx, item := range items {
		itemBuf.Reset()
		if idx >= MaxBatchItems {
			s.writeBatchOverflowError(item, &itemBuf)
		} else {
			s.dispatchSingle(ctx, firstJSONKind(item), item, returned, &itemBuf)
		}
		if itemBuf.Len() == 0 {
			continue
		}
		if count == 0 {
			out.WriteByte('[')
		} else {
			out.WriteByte(',')
		}
		out.Write(itemBuf.Bytes())
		count++
	}
	if count > 0 {
		out.WriteString("]\n")
	}
}

func (s *Server) writeBatchOverflowError(item json.RawMessage, out *bytes.Buffer) {
	_, id, hasID, errOK := parseJSONRPCEnvelope(firstJSONKind(item), item)
	if !errOK {
		writeErrorResponse(out, id, -32600, "invalid request")
		return
	}
	if !hasID {
		return
	}
	writeErrorResponse(out, id, -32600, "batch limit exceeded")
}

func (s *Server) dispatchSingle(
	ctx context.Context,
	kind jsontext.Kind,
	raw json.RawMessage,
	returned *[]model.RequestID,
	out *bytes.Buffer,
) {
	fields, id, hasID, method, ok := parseJSONRPCObject(kind, raw)
	if !ok {
		writeErrorResponse(out, id, -32600, "invalid request")
		return
	}
	if !hasID {
		if s.lifecycle == lifecycleAwaitInitialized && method == "notifications/initialized" {
			s.lifecycle = lifecycleReady
		}
		return
	}

	if s.lifecycle == lifecycleAwaitInitialize && method != "initialize" {
		writeErrorResponse(out, id, -32002, "server not initialized")
		return
	}
	if s.lifecycle == lifecycleAwaitInitialized {
		writeErrorResponse(out, id, -32002, "initialization notification required")
		return
	}
	if s.lifecycle == lifecycleReady && method == "initialize" {
		writeErrorResponse(out, id, -32600, "already initialized")
		return
	}

	switch method {
	case "initialize":
		s.handleInitialize(id, fields["params"], out)
	case "ping":
		writeSuccessRaw(out, id, rawEmptyObject)
	case "tools/list":
		var res bytes.Buffer
		res.WriteString(`{"tools":[`)
		res.Write(s.toolJSON)
		res.WriteString(`]}`)
		writeSuccessRaw(out, id, res.Bytes())
	case "tools/call":
		s.handleToolsCall(ctx, id, fields["params"], returned, out)
	default:
		writeErrorResponse(out, id, -32601, "method not found")
	}
}

func (s *Server) handleInitialize(id json.RawMessage, rawParams json.RawMessage, out *bytes.Buffer) {
	if len(rawParams) == 0 || firstJSONKind(rawParams) != '{' {
		writeErrorResponse(out, id, -32602, "invalid initialize params")
		return
	}
	params, ok := decodeJSONObjectMap(rawParams)
	if !ok {
		writeErrorResponse(out, id, -32602, "invalid initialize params")
		return
	}
	offeredVersion, ok := decodeJSONString(params["protocolVersion"])
	if !ok {
		writeErrorResponse(out, id, -32602, "invalid initialize params")
		return
	}
	if len(params["clientInfo"]) == 0 || firstJSONKind(params["clientInfo"]) != '{' {
		writeErrorResponse(out, id, -32602, "invalid initialize params")
		return
	}
	clientInfo, ok := decodeJSONObjectMap(params["clientInfo"])
	if !ok {
		writeErrorResponse(out, id, -32602, "invalid initialize params")
		return
	}
	if _, ok := decodeJSONString(clientInfo["name"]); !ok {
		writeErrorResponse(out, id, -32602, "invalid initialize params")
		return
	}
	if _, ok := decodeJSONString(clientInfo["version"]); !ok {
		writeErrorResponse(out, id, -32602, "invalid initialize params")
		return
	}
	if len(params["capabilities"]) == 0 || firstJSONKind(params["capabilities"]) != '{' {
		writeErrorResponse(out, id, -32602, "invalid initialize params")
		return
	}

	negotiated := NegotiateProtocolVersion(offeredVersion)
	s.lifecycle = lifecycleAwaitInitialized

	result := struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools struct{} `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
		Instructions string `json:"instructions"`
	}{
		ProtocolVersion: negotiated,
		Instructions:    StaticInstructions,
	}
	result.ServerInfo.Name = ToolName
	result.ServerInfo.Version = s.buildVersion

	resBytes, err := codec.MarshalCanonical(result)
	if err != nil {
		writeErrorResponse(out, id, -32603, "internal error")
		return
	}
	writeSuccessRaw(out, id, resBytes)
}

func (s *Server) handleToolsCall(
	ctx context.Context,
	id json.RawMessage,
	rawParams json.RawMessage,
	returned *[]model.RequestID,
	out *bytes.Buffer,
) {
	if len(rawParams) == 0 || firstJSONKind(rawParams) != '{' {
		writeErrorResponse(out, id, -32602, "invalid tool call")
		return
	}
	params, ok := decodeJSONObjectMap(rawParams)
	if !ok {
		writeErrorResponse(out, id, -32602, "invalid tool call")
		return
	}
	name, ok := decodeJSONString(params["name"])
	if !ok {
		writeErrorResponse(out, id, -32602, "invalid tool call")
		return
	}
	if name != ToolName {
		writeErrorResponse(out, id, -32602, "unknown tool")
		return
	}
	rawArgs, exists := params["arguments"]
	if !exists {
		writeErrorResponse(out, id, -32602, "missing arguments")
		return
	}
	var input model.McpToolInput
	if err := codec.UnmarshalStrict(rawArgs, &input); err != nil || input.Validate() != nil {
		writeErrorResponse(out, id, -32602, "invalid arguments")
		return
	}

	isSearch := input.Action == model.McpActionSearch
	if isSearch && len(*returned) >= MaxPendingReturns {
		writeErrorResponse(out, id, -32600, "pending mcp return limit exceeded")
		return
	}

	reused := s.client != nil
	if s.client == nil {
		conn, err := ipc.Connect(ctx, s.socketPath, s.buildVersion, ipc.ClientMCP, s.frameTimeout)
		if err != nil {
			writeErrorResponse(out, id, -32603, "daemon unavailable")
			return
		}
		s.client = conn
	}

	cmd := ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input:     input,
			ClientCwd: s.clientCwd,
		},
	}

	reqID := model.NewRequestID()
	resp, err := s.client.Call(ctx, reqID, cmd)
	if err != nil && reused && ctx.Err() == nil && shouldRetryStaleConn(input.Action, err) {
		s.dropClient(returned)
		conn, connErr := ipc.Connect(ctx, s.socketPath, s.buildVersion, ipc.ClientMCP, s.frameTimeout)
		if connErr != nil {
			writeErrorResponse(out, id, -32603, "daemon unavailable")
			return
		}
		s.client = conn
		reqID = model.NewRequestID()
		resp, err = s.client.Call(ctx, reqID, cmd)
	}
	if err != nil {
		if !isWireError(err) {
			s.dropClient(returned)
		}
		writeErrorResponse(out, id, -32603, "daemon request failed")
		return
	}
	if resp.Kind != ipc.ResponseMcpResult || resp.McpResult == nil {
		s.dropClient(returned)
		writeErrorResponse(out, id, -32603, "unexpected daemon response")
		return
	}

	envBytes, err := codec.MarshalCanonical(*resp.McpResult)
	if err != nil {
		writeErrorResponse(out, id, -32603, "failed to encode tool result")
		return
	}
	textJSON, err := codec.MarshalCanonical(string(envBytes))
	if err != nil {
		writeErrorResponse(out, id, -32603, "failed to encode tool result")
		return
	}

	if isSearch && ipc.ExtractPendingMcpReturn(reqID, resp) != nil {
		*returned = append(*returned, reqID)
	}

	// Emit dual content[0].text + structuredContent from the exact same compact
	// canonical JSON bytes so both representations are guaranteed byte-identical.
	out.WriteString(`{"jsonrpc":"2.0","id":`)
	writeCanonicalID(out, id)
	out.WriteString(`,"result":{"content":[{"type":"text","text":`)
	out.Write(textJSON)
	out.WriteString(`}],"structuredContent":`)
	out.Write(envBytes)
	out.WriteString(`,"isError":false}}`)
}

// --- Minimal Strict JSON-RPC Wire Helpers ---

var (
	rawNullID      = json.RawMessage("null")
	rawEmptyObject = []byte("{}")
)

func parseSingleJSONValue(data []byte) (jsontext.Kind, json.RawMessage, bool) {
	if !utf8.Valid(data) {
		return 0, nil, false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowInvalidUTF8(false))
	val, err := dec.ReadValue()
	if err != nil {
		return 0, nil, false
	}
	trimmed := bytes.TrimSpace(val)
	if len(trimmed) == 0 {
		return 0, nil, false
	}
	kind := jsontext.Value(trimmed).Kind()
	copied := append(json.RawMessage(nil), trimmed...)
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return 0, nil, false
	}
	return kind, copied, true
}

func firstJSONKind(raw json.RawMessage) jsontext.Kind {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0
	}
	return jsontext.Value(trimmed).Kind()
}

func splitJSONArray(raw json.RawMessage) ([]json.RawMessage, bool) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw), jsontext.AllowInvalidUTF8(false))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '[' {
		return nil, false
	}
	var items []json.RawMessage
	for dec.PeekKind() != ']' {
		v, err := dec.ReadValue()
		if err != nil {
			return nil, false
		}
		items = append(items, append(json.RawMessage(nil), bytes.TrimSpace(v)...))
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return items, true
}

func decodeJSONObjectMap(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw), jsontext.AllowInvalidUTF8(false))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return nil, false
	}
	out := make(map[string]json.RawMessage)
	for dec.PeekKind() != '}' {
		kTok, err := dec.ReadToken()
		if err != nil || kTok.Kind() != '"' {
			return nil, false
		}
		key := kTok.String()
		v, err := dec.ReadValue()
		if err != nil {
			return nil, false
		}
		out[key] = append(json.RawMessage(nil), bytes.TrimSpace(v)...)
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return out, true
}

func decodeJSONString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

// validateJSONRPCID strictly validates a JSON-RPC 2.0 request ID (JSON string,
// finite JSON number, or JSON null) and returns its canonical single-line JSON
// encoding guaranteed to contain no raw CR/LF or control bytes.
func validateJSONRPCID(raw json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !utf8.Valid(trimmed) {
		return nil, false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed), jsontext.AllowInvalidUTF8(false))
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, false
	}
	kind := tok.Kind()
	var strVal string
	if kind == '"' {
		strVal = tok.String()
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	switch kind {
	case 'n':
		return rawNullID, true
	case '"':
		canon, err := codec.MarshalCanonical(strVal)
		if err != nil || bytes.ContainsAny(canon, "\r\n") {
			return nil, false
		}
		return json.RawMessage(canon), true
	case '0':
		for _, b := range trimmed {
			if b <= 0x20 || b >= 0x7f {
				return nil, false
			}
		}
		f, err := strconv.ParseFloat(string(trimmed), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, false
		}
		return append(json.RawMessage(nil), trimmed...), true
	default:
		return nil, false
	}
}

func writeCanonicalID(out *bytes.Buffer, id json.RawMessage) {
	canon, ok := validateJSONRPCID(id)
	if !ok {
		canon = rawNullID
	}
	out.Write(canon)
}

func parseJSONRPCEnvelope(kind jsontext.Kind, raw json.RawMessage) (method string, id json.RawMessage, hasID bool, ok bool) {
	_, id, hasID, method, ok = parseJSONRPCObject(kind, raw)
	return method, id, hasID, ok
}

func parseJSONRPCObject(kind jsontext.Kind, raw json.RawMessage) (fields map[string]json.RawMessage, id json.RawMessage, hasID bool, method string, ok bool) {
	if kind != '{' {
		return nil, rawNullID, false, "", false
	}
	fields, decOK := decodeJSONObjectMap(raw)
	if !decOK {
		return nil, rawNullID, false, "", false
	}
	idVal, idPresent := fields["id"]
	if idPresent {
		canonID, idOK := validateJSONRPCID(idVal)
		if !idOK {
			return nil, rawNullID, false, "", false
		}
		id = canonID
		hasID = true
	} else {
		id = rawNullID
	}
	ver, verOK := decodeJSONString(fields["jsonrpc"])
	if !verOK || ver != "2.0" {
		return nil, id, hasID, "", false
	}
	m, mOK := decodeJSONString(fields["method"])
	if !mOK {
		return nil, id, hasID, "", false
	}
	return fields, id, hasID, m, true
}

func writeSuccessRaw(out *bytes.Buffer, id json.RawMessage, resultJSON []byte) {
	out.WriteString(`{"jsonrpc":"2.0","id":`)
	writeCanonicalID(out, id)
	out.WriteString(`,"result":`)
	out.Write(resultJSON)
	out.WriteByte('}')
}

func writeErrorResponse(out *bytes.Buffer, id json.RawMessage, code int, message string) {
	msgBytes, err := codec.MarshalCanonical(message)
	if err != nil {
		msgBytes = []byte(`"internal error"`)
	}
	out.WriteString(`{"jsonrpc":"2.0","id":`)
	writeCanonicalID(out, id)
	out.WriteString(`,"error":{"code":`)
	writeInt(out, code)
	out.WriteString(`,"message":`)
	out.Write(msgBytes)
	out.WriteString(`}}`)
}

func writeInt(out *bytes.Buffer, v int) {
	if v < 0 {
		out.WriteByte('-')
		v = -v
	}
	var digits [20]byte
	i := len(digits)
	if v == 0 {
		out.WriteByte('0')
		return
	}
	for v > 0 {
		i--
		digits[i] = byte('0' + v%10)
		v /= 10
	}
	out.Write(digits[i:])
}
