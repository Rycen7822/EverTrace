package ipc

import (
	"encoding/json"
	"fmt"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

// ClientKind identifies the caller class authenticating over evertraced-v1.sock.
type ClientKind string

const (
	ClientCLI  ClientKind = "cli"
	ClientHook ClientKind = "hook"
	ClientMCP  ClientKind = "mcp"
	ClientWeb  ClientKind = "web"
)

func (k ClientKind) Valid() bool {
	switch k {
	case ClientCLI, ClientHook, ClientMCP, ClientWeb:
		return true
	default:
		return false
	}
}

func (k *ClientKind) UnmarshalText(b []byte) error { return unmarshalEnum(k, b, "client_kind") }

// Handshake is the mandatory first client frame on every UDS connection.
type Handshake struct {
	ProtocolVersion uint32     `json:"protocol_version"`
	ClientKind      ClientKind `json:"client_kind"`
	BuildID         string     `json:"build_id"`
	MaxFrame        uint32     `json:"max_frame"`
}

// HandshakeAck is the daemon's handshake response establishing negotiated_max.
type HandshakeAck struct {
	ProtocolVersion uint32 `json:"protocol_version"`
	BuildID         string `json:"build_id"`
	MaxFrame        uint32 `json:"max_frame"`
}

// Notification is the closed set of asynchronous daemon-to-client notifications.
type Notification string

const (
	NotificationServerStopping Notification = "server_stopping"
)

func (n Notification) Valid() bool { return n == NotificationServerStopping }

func (n *Notification) UnmarshalText(b []byte) error { return unmarshalEnum(n, b, "notification") }

// NotificationEnvelope wraps a server notification body.
type NotificationEnvelope struct {
	Notification Notification `json:"notification"`
}

// ClientEnvelopeKind discriminates client-to-server wire frames.
type ClientEnvelopeKind string

const (
	ClientEnvelopeHandshake ClientEnvelopeKind = "handshake"
	ClientEnvelopeCommand   ClientEnvelopeKind = "command"
)

// ClientEnvelope is the adjacently tagged (`kind` + `body`) client wire frame.
type ClientEnvelope struct {
	Kind      ClientEnvelopeKind
	Handshake *Handshake
	Command   *CommandEnvelope
}

func (e ClientEnvelope) MarshalJSON() ([]byte, error) {
	switch e.Kind {
	case ClientEnvelopeHandshake:
		return marshalAdjacentPtr(string(e.Kind), e.Handshake)
	case ClientEnvelopeCommand:
		return marshalAdjacentPtr(string(e.Kind), e.Command)
	default:
		return nil, ErrFrameSerialization
	}
}

func (e *ClientEnvelope) UnmarshalJSON(data []byte) error {
	tag, body, hasBody, err := codec.UnmarshalAdjacent(data, "kind", "body")
	if err != nil {
		return err
	}
	if !hasBody {
		return fmt.Errorf("%w: missing body", ErrFrameInvalidJSON)
	}
	switch ClientEnvelopeKind(tag) {
	case ClientEnvelopeHandshake:
		hs, err := unmarshalStrictPtr[Handshake](body)
		if err != nil {
			return err
		}
		if !hs.ClientKind.Valid() {
			return fmt.Errorf("%w: missing client_kind", ErrFrameInvalidJSON)
		}
		*e = ClientEnvelope{Kind: ClientEnvelopeHandshake, Handshake: hs}
		return nil
	case ClientEnvelopeCommand:
		cmd, err := unmarshalStrictPtr[CommandEnvelope](body)
		if err != nil {
			return err
		}
		if err := cmd.RequestID.Validate(); err != nil {
			return err
		}
		if cmd.Command.Kind == "" {
			return fmt.Errorf("%w: missing command", ErrFrameInvalidJSON)
		}
		*e = ClientEnvelope{Kind: ClientEnvelopeCommand, Command: cmd}
		return nil
	default:
		return fmt.Errorf("%w: client envelope kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

// ServerEnvelopeKind discriminates server-to-client wire frames.
type ServerEnvelopeKind string

const (
	ServerEnvelopeHandshakeAck ServerEnvelopeKind = "handshake_ack"
	ServerEnvelopeResponse     ServerEnvelopeKind = "response"
	ServerEnvelopeNotification ServerEnvelopeKind = "notification"
	ServerEnvelopeError        ServerEnvelopeKind = "error"
)

// ServerEnvelope is the adjacently tagged (`kind` + `body`) daemon wire frame.
type ServerEnvelope struct {
	Kind         ServerEnvelopeKind
	HandshakeAck *HandshakeAck
	Response     *ResponseEnvelope
	Notification *NotificationEnvelope
	Error        *WireError
}

func (e ServerEnvelope) MarshalJSON() ([]byte, error) {
	switch e.Kind {
	case ServerEnvelopeHandshakeAck:
		return marshalAdjacentPtr(string(e.Kind), e.HandshakeAck)
	case ServerEnvelopeResponse:
		return marshalAdjacentPtr(string(e.Kind), e.Response)
	case ServerEnvelopeNotification:
		return marshalAdjacentPtr(string(e.Kind), e.Notification)
	case ServerEnvelopeError:
		return marshalAdjacentPtr(string(e.Kind), e.Error)
	default:
		return nil, ErrFrameSerialization
	}
}

func (e *ServerEnvelope) UnmarshalJSON(data []byte) error {
	tag, body, hasBody, err := codec.UnmarshalAdjacent(data, "kind", "body")
	if err != nil {
		return err
	}
	if !hasBody {
		return fmt.Errorf("%w: missing body", ErrFrameInvalidJSON)
	}
	switch ServerEnvelopeKind(tag) {
	case ServerEnvelopeHandshakeAck:
		ack, err := unmarshalStrictPtr[HandshakeAck](body)
		if err != nil {
			return err
		}
		*e = ServerEnvelope{Kind: ServerEnvelopeHandshakeAck, HandshakeAck: ack}
		return nil
	case ServerEnvelopeResponse:
		resp, err := unmarshalStrictPtr[ResponseEnvelope](body)
		if err != nil {
			return err
		}
		if err := resp.RequestID.Validate(); err != nil {
			return err
		}
		if resp.Response.Kind == "" {
			return fmt.Errorf("%w: missing response", ErrFrameInvalidJSON)
		}
		*e = ServerEnvelope{Kind: ServerEnvelopeResponse, Response: resp}
		return nil
	case ServerEnvelopeNotification:
		notif, err := unmarshalStrictPtr[NotificationEnvelope](body)
		if err != nil {
			return err
		}
		if !notif.Notification.Valid() {
			return fmt.Errorf("%w: invalid notification", ErrFrameInvalidJSON)
		}
		*e = ServerEnvelope{Kind: ServerEnvelopeNotification, Notification: notif}
		return nil
	case ServerEnvelopeError:
		we, err := unmarshalStrictPtr[WireError](body)
		if err != nil {
			return err
		}
		if err := we.Validate(); err != nil {
			return err
		}
		*e = ServerEnvelope{Kind: ServerEnvelopeError, Error: we}
		return nil
	default:
		return fmt.Errorf("%w: server envelope kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

// --- Command & Response Envelopes ---

type CommandEnvelope struct {
	RequestID model.RequestID `json:"request_id"`
	Command   Command         `json:"command"`
}

type ResponseEnvelope struct {
	RequestID model.RequestID `json:"request_id"`
	Response  Response        `json:"response"`
}

// --- Private Wire Codec Helpers ---

func unmarshalEnum[T interface {
	~string
	Valid() bool
}](dst *T, b []byte, label string) error {
	v := T(b)
	if !v.Valid() {
		return fmt.Errorf("%w: %s=%q", ErrFrameInvalidJSON, label, string(b))
	}
	*dst = v
	return nil
}

func marshalExternalPtr[T any](kind string, ptr *T) ([]byte, error) {
	if ptr == nil {
		return nil, ErrFrameSerialization
	}
	return codec.MarshalExternalVariant(kind, *ptr)
}

func marshalAdjacentPtr[T any](kind string, ptr *T) ([]byte, error) {
	if ptr == nil {
		return nil, ErrFrameSerialization
	}
	return codec.MarshalAdjacent("kind", kind, "body", *ptr, true)
}

func unmarshalStrictPtr[T any](body json.RawMessage) (*T, error) {
	var v T
	if err := codec.UnmarshalStrict(body, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func validWireRef(v string) bool {
	return len(v) > 0 && len(v) <= 512 && !hasControlChars(v)
}
