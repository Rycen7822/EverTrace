//go:build linux

package mcpstdio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
	"unicode/utf8"

	"evertrace/core/buildinfo"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
)

const maxStdioLineBytes = 16 * 1024 * 1024

type lifecycleState uint8

const (
	lifecycleAwaitInitialize lifecycleState = iota
	lifecycleAwaitInitialized
	lifecycleReady
)

type Options struct {
	SocketPath   string
	ClientCwd    string
	BuildVersion string
	FrameTimeout time.Duration
}

type Server struct {
	socketPath   string
	clientCwd    string
	buildVersion string
	frameTimeout time.Duration

	lifecycle lifecycleState
	client    *ipc.LocalClient
	toolJSON  json.RawMessage
}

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

func (s *Server) Close() error {
	if s.client == nil {
		return nil
	}
	err := s.client.Close()
	s.client = nil
	return err
}

func RunStdio(ctx context.Context, explicitConfig string) error {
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

// Serve serves line-delimited JSON-RPC 2.0 on in/out.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	reader := bufio.NewReaderSize(in, 64*1024)
	writer := bufio.NewWriterSize(out, 64*1024)
	var outBuf bytes.Buffer
	outBuf.Grow(4096)

	for {
		line, eof, err := readBoundedLine(reader, maxStdioLineBytes)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				outBuf.Reset()
				writeRPC(&outBuf, rawNullID, nil, &rpcError{Code: -32600, Message: "invalid request"})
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
		if trimmed := bytes.TrimRight(line, "\r\n"); len(trimmed) > 0 {
			outBuf.Reset()
			s.dispatchLine(ctx, trimmed, &outBuf)
			if outBuf.Len() > 0 {
				if _, wErr := writer.Write(outBuf.Bytes()); wErr != nil {
					return wErr
				}
				if fErr := writer.Flush(); fErr != nil {
					return fErr
				}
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

func (s *Server) dropClient() {
	if s.client != nil {
		_ = s.client.Close()
		s.client = nil
	}
}

func isWireError(err error) bool {
	var we ipc.WireError
	var wePtr *ipc.WireError
	return err != nil && (errors.As(err, &we) || (errors.As(err, &wePtr) && wePtr != nil))
}

func shouldRetryStaleConn(action model.McpAction, err error) bool {
	if err == nil || isWireError(err) || errors.Is(err, ipc.ErrTimeout) || errors.Is(err, ipc.ErrFrameTimeout) {
		return false
	}
	if errors.Is(err, ipc.ErrServerStopping) || isWriteDisconnectError(err) {
		return true
	}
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
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ENOTCONN) || errors.Is(err, syscall.ESHUTDOWN) || errors.Is(err, net.ErrClosed)
}

func isReadDisconnectError(err error) bool {
	return errors.Is(err, ipc.ErrFrameClosed) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ENOTCONN) || errors.Is(err, net.ErrClosed)
}

func (s *Server) dispatchLine(ctx context.Context, line []byte, out *bytes.Buffer) {
	kind, raw, ok := parseSingleJSONValue(line)
	if !ok {
		writeRPC(out, rawNullID, nil, &rpcError{Code: -32700, Message: "parse error"})
		out.WriteByte('\n')
		return
	}
	if kind == '[' {
		s.dispatchBatch(ctx, raw, out)
		return
	}
	before := out.Len()
	s.dispatchSingle(ctx, raw, out)
	if out.Len() > before {
		out.WriteByte('\n')
	}
}

func (s *Server) dispatchBatch(ctx context.Context, rawArray json.RawMessage, out *bytes.Buffer) {
	var items []json.RawMessage
	if err := jsonv2.Unmarshal(rawArray, &items, rpcDecodeOpts); err != nil {
		writeRPC(out, rawNullID, nil, &rpcError{Code: -32700, Message: "parse error"})
		out.WriteByte('\n')
		return
	}
	if len(items) == 0 {
		writeRPC(out, rawNullID, nil, &rpcError{Code: -32600, Message: "invalid request"})
		out.WriteByte('\n')
		return
	}

	var itemBuf bytes.Buffer
	count := 0
	for idx, item := range items {
		itemBuf.Reset()
		if idx >= MaxBatchItems {
			_, id, hasID, ok := parseRPCRequest(item)
			if !ok {
				writeRPC(&itemBuf, id, nil, &rpcError{Code: -32600, Message: "invalid request"})
			} else if hasID {
				writeRPC(&itemBuf, id, nil, &rpcError{Code: -32600, Message: "batch limit exceeded"})
			}
		} else {
			s.dispatchSingle(ctx, item, &itemBuf)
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

func (s *Server) dispatchSingle(ctx context.Context, raw json.RawMessage, out *bytes.Buffer) {
	req, id, hasID, ok := parseRPCRequest(raw)
	if !ok {
		writeRPC(out, id, nil, &rpcError{Code: -32600, Message: "invalid request"})
		return
	}
	if !hasID {
		if s.lifecycle == lifecycleAwaitInitialized && req.method == "notifications/initialized" {
			s.lifecycle = lifecycleReady
		}
		return
	}

	if s.lifecycle == lifecycleAwaitInitialize && req.method != "initialize" {
		writeRPC(out, id, nil, &rpcError{Code: -32002, Message: "server not initialized"})
		return
	}
	if s.lifecycle == lifecycleAwaitInitialized {
		writeRPC(out, id, nil, &rpcError{Code: -32002, Message: "initialization notification required"})
		return
	}
	if s.lifecycle == lifecycleReady && req.method == "initialize" {
		writeRPC(out, id, nil, &rpcError{Code: -32600, Message: "already initialized"})
		return
	}

	switch req.method {
	case "initialize":
		s.handleInitialize(id, req.Params, out)
	case "ping":
		writeRPC(out, id, rawEmptyObject, nil)
	case "tools/list":
		writeRPC(out, id, struct {
			Tools []json.RawMessage `json:"tools"`
		}{Tools: []json.RawMessage{s.toolJSON}}, nil)
	case "tools/call":
		s.handleToolsCall(ctx, id, req.Params, out)
	default:
		writeRPC(out, id, nil, &rpcError{Code: -32601, Message: "method not found"})
	}
}

func (s *Server) handleInitialize(id json.RawMessage, rawParams json.RawMessage, out *bytes.Buffer) {
	var params struct {
		ProtocolVersion *string `json:"protocolVersion"`
		ClientInfo      *struct {
			Name    *string `json:"name"`
			Version *string `json:"version"`
		} `json:"clientInfo"`
		Capabilities json.RawMessage `json:"capabilities"`
	}
	if trimmed := bytes.TrimSpace(rawParams); len(trimmed) == 0 || trimmed[0] != '{' ||
		jsonv2.Unmarshal(trimmed, &params, rpcDecodeOpts) != nil ||
		params.ProtocolVersion == nil || params.ClientInfo == nil ||
		params.ClientInfo.Name == nil || params.ClientInfo.Version == nil ||
		len(bytes.TrimSpace(params.Capabilities)) == 0 || bytes.TrimSpace(params.Capabilities)[0] != '{' {
		writeRPC(out, id, nil, &rpcError{Code: -32602, Message: "invalid initialize params"})
		return
	}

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
		ProtocolVersion: NegotiateProtocolVersion(*params.ProtocolVersion),
		Instructions:    StaticInstructions,
	}
	result.ServerInfo.Name = ToolName
	result.ServerInfo.Version = s.buildVersion
	writeRPC(out, id, result, nil)
}

func (s *Server) handleToolsCall(ctx context.Context, id json.RawMessage, rawParams json.RawMessage, out *bytes.Buffer) {
	var params struct {
		Name      *string `json:"name"`
		Arguments optRaw  `json:"arguments"`
	}
	if trimmed := bytes.TrimSpace(rawParams); len(trimmed) == 0 || trimmed[0] != '{' ||
		jsonv2.Unmarshal(trimmed, &params, rpcDecodeOpts) != nil || params.Name == nil {
		writeRPC(out, id, nil, &rpcError{Code: -32602, Message: "invalid tool call"})
		return
	}
	if *params.Name != ToolName {
		writeRPC(out, id, nil, &rpcError{Code: -32602, Message: "unknown tool"})
		return
	}
	if !params.Arguments.set {
		writeRPC(out, id, nil, &rpcError{Code: -32602, Message: "missing arguments"})
		return
	}
	var input model.McpToolInput
	if err := codec.UnmarshalStrict(params.Arguments.val, &input); err != nil || input.Validate() != nil {
		writeRPC(out, id, nil, &rpcError{Code: -32602, Message: "invalid arguments"})
		return
	}

	reused := s.client != nil
	if s.client == nil {
		conn, err := ipc.Connect(ctx, s.socketPath, s.buildVersion, ipc.ClientMCP, s.frameTimeout)
		if err != nil {
			writeRPC(out, id, nil, &rpcError{Code: -32603, Message: "daemon unavailable"})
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

	resp, err := s.client.Call(ctx, model.NewRequestID(), cmd)
	if err != nil && reused && ctx.Err() == nil && shouldRetryStaleConn(input.Action, err) {
		s.dropClient()
		conn, connErr := ipc.Connect(ctx, s.socketPath, s.buildVersion, ipc.ClientMCP, s.frameTimeout)
		if connErr != nil {
			writeRPC(out, id, nil, &rpcError{Code: -32603, Message: "daemon unavailable"})
			return
		}
		s.client = conn
		resp, err = s.client.Call(ctx, model.NewRequestID(), cmd)
	}
	if err != nil {
		if !isWireError(err) {
			s.dropClient()
		}
		writeRPC(out, id, nil, &rpcError{Code: -32603, Message: "daemon request failed"})
		return
	}
	if resp.Kind != ipc.ResponseMcpResult || resp.McpResult == nil {
		s.dropClient()
		writeRPC(out, id, nil, &rpcError{Code: -32603, Message: "unexpected daemon response"})
		return
	}

	envBytes, err := codec.MarshalCanonical(*resp.McpResult)
	if err != nil {
		writeRPC(out, id, nil, &rpcError{Code: -32603, Message: "failed to encode tool result"})
		return
	}
	type textItem struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	writeRPC(out, id, struct {
		Content           []textItem      `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent"`
		IsError           bool            `json:"isError"`
	}{
		Content:           []textItem{{Type: "text", Text: string(envBytes)}},
		StructuredContent: json.RawMessage(envBytes),
		IsError:           false,
	}, nil)
}

var (
	rawNullID      = json.RawMessage("null")
	rawEmptyObject = json.RawMessage("{}")
	rpcDecodeOpts  = jsonv2.JoinOptions(
		json.DefaultOptionsV1(),
		jsonv2.MatchCaseInsensitiveNames(false),
		jsontext.AllowDuplicateNames(true),
		jsontext.AllowInvalidUTF8(false),
	)
)

type optRaw struct {
	val json.RawMessage
	set bool
}

func (r *optRaw) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	v, err := dec.ReadValue()
	if err != nil {
		return err
	}
	r.val = append(json.RawMessage(nil), bytes.TrimSpace(v)...)
	r.set = true
	return nil
}

type rpcRequest struct {
	JSONRPC json.RawMessage `json:"jsonrpc"`
	ID      optRaw          `json:"id"`
	Method  json.RawMessage `json:"method"`
	Params  json.RawMessage `json:"params"`
	method  string
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func parseSingleJSONValue(data []byte) (jsontext.Kind, json.RawMessage, bool) {
	if !utf8.Valid(data) {
		return 0, nil, false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(false))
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

func parseRPCRequest(raw json.RawMessage) (rpcRequest, json.RawMessage, bool, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return rpcRequest{}, rawNullID, false, false
	}
	var req rpcRequest
	if err := jsonv2.Unmarshal(trimmed, &req, rpcDecodeOpts); err != nil {
		return rpcRequest{}, rawNullID, false, false
	}
	id := rawNullID
	hasID := false
	if req.ID.set {
		canonID, ok := validateJSONRPCID(req.ID.val)
		if !ok {
			return rpcRequest{}, rawNullID, false, false
		}
		id, hasID = canonID, true
	}
	ver, err := jsontext.AppendUnquote(nil, bytes.TrimSpace(req.JSONRPC))
	if err != nil || string(ver) != "2.0" {
		return rpcRequest{}, id, hasID, false
	}
	method, err := jsontext.AppendUnquote(nil, bytes.TrimSpace(req.Method))
	if err != nil {
		return rpcRequest{}, id, hasID, false
	}
	req.method = string(method)
	return req, id, hasID, true
}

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

func writeRPC(out *bytes.Buffer, id json.RawMessage, result any, rpcErr *rpcError) {
	canon, ok := validateJSONRPCID(id)
	if !ok {
		canon = rawNullID
	}
	b, err := codec.MarshalCanonical(rpcResponse{
		JSONRPC: "2.0",
		ID:      canon,
		Result:  result,
		Error:   rpcErr,
	})
	if err != nil {
		out.WriteString(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}`)
		return
	}
	out.Write(b)
}
