package ipc

import (
	"fmt"

	"evertrace/core/codec"
	"evertrace/core/model"
)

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

type Handshake struct {
	ProtocolVersion uint32     `json:"protocol_version"`
	ClientKind      ClientKind `json:"client_kind"`
	BuildID         string     `json:"build_id"`
	MaxFrame        uint32     `json:"max_frame"`
}

type HandshakeAck struct {
	ProtocolVersion uint32 `json:"protocol_version"`
	BuildID         string `json:"build_id"`
	MaxFrame        uint32 `json:"max_frame"`
}

type Notification string

const (
	NotificationServerStopping Notification = "server_stopping"
)

func (n Notification) Valid() bool { return n == NotificationServerStopping }

func (n *Notification) UnmarshalText(b []byte) error { return unmarshalEnum(n, b, "notification") }

type NotificationEnvelope struct {
	Notification Notification `json:"notification"`
}

type ClientEnvelopeKind string

const (
	ClientEnvelopeHandshake ClientEnvelopeKind = "handshake"
	ClientEnvelopeCommand   ClientEnvelopeKind = "command"
)

func (k ClientEnvelopeKind) Valid() bool {
	return k == ClientEnvelopeHandshake || k == ClientEnvelopeCommand
}

func (k *ClientEnvelopeKind) UnmarshalText(b []byte) error {
	return unmarshalEnum(k, b, "client_envelope kind")
}

type ClientEnvelope struct {
	Kind      ClientEnvelopeKind `json:"kind"`
	Handshake *Handshake         `json:"handshake,omitempty"`
	Command   *CommandEnvelope   `json:"command,omitempty"`
}

func (e ClientEnvelope) Validate() error {
	switch e.Kind {
	case ClientEnvelopeHandshake:
		if e.Handshake == nil || e.Command != nil || !e.Handshake.ClientKind.Valid() {
			return fmt.Errorf("%w: invalid handshake envelope", ErrFrameInvalidJSON)
		}
		return nil
	case ClientEnvelopeCommand:
		if e.Command == nil || e.Handshake != nil {
			return fmt.Errorf("%w: invalid command envelope", ErrFrameInvalidJSON)
		}
		if err := e.Command.RequestID.Validate(); err != nil {
			return err
		}
		if !e.Command.Command.Kind.Valid() {
			return fmt.Errorf("%w: missing command", ErrFrameInvalidJSON)
		}
		return nil
	default:
		return fmt.Errorf("%w: client envelope kind=%q", codec.ErrUnknownDiscriminator, e.Kind)
	}
}

type ServerEnvelopeKind string

const (
	ServerEnvelopeHandshakeAck ServerEnvelopeKind = "handshake_ack"
	ServerEnvelopeResponse     ServerEnvelopeKind = "response"
	ServerEnvelopeNotification ServerEnvelopeKind = "notification"
	ServerEnvelopeError        ServerEnvelopeKind = "error"
)

func (k ServerEnvelopeKind) Valid() bool {
	switch k {
	case ServerEnvelopeHandshakeAck, ServerEnvelopeResponse, ServerEnvelopeNotification, ServerEnvelopeError:
		return true
	default:
		return false
	}
}

func (k *ServerEnvelopeKind) UnmarshalText(b []byte) error {
	return unmarshalEnum(k, b, "server_envelope kind")
}

type ServerEnvelope struct {
	Kind         ServerEnvelopeKind    `json:"kind"`
	HandshakeAck *HandshakeAck         `json:"handshake_ack,omitempty"`
	Response     *ResponseEnvelope     `json:"response,omitempty"`
	Notification *NotificationEnvelope `json:"notification,omitempty"`
	Error        *WireError            `json:"error,omitempty"`
}

func (e ServerEnvelope) Validate() error {
	switch e.Kind {
	case ServerEnvelopeHandshakeAck:
		if e.HandshakeAck == nil || e.Response != nil || e.Notification != nil || e.Error != nil {
			return fmt.Errorf("%w: invalid handshake_ack envelope", ErrFrameInvalidJSON)
		}
		return nil
	case ServerEnvelopeResponse:
		if e.Response == nil || e.HandshakeAck != nil || e.Notification != nil || e.Error != nil {
			return fmt.Errorf("%w: invalid response envelope", ErrFrameInvalidJSON)
		}
		if err := e.Response.RequestID.Validate(); err != nil {
			return err
		}
		if !e.Response.Response.Validate() {
			return fmt.Errorf("%w: invalid response payload", ErrFrameInvalidJSON)
		}
		return nil
	case ServerEnvelopeNotification:
		if e.Notification == nil || e.HandshakeAck != nil || e.Response != nil || e.Error != nil || !e.Notification.Notification.Valid() {
			return fmt.Errorf("%w: invalid notification envelope", ErrFrameInvalidJSON)
		}
		return nil
	case ServerEnvelopeError:
		if e.Error == nil || e.HandshakeAck != nil || e.Response != nil || e.Notification != nil {
			return fmt.Errorf("%w: invalid error envelope", ErrFrameInvalidJSON)
		}
		return e.Error.Validate()
	default:
		return fmt.Errorf("%w: server envelope kind=%q", codec.ErrUnknownDiscriminator, e.Kind)
	}
}

type CommandEnvelope struct {
	RequestID model.RequestID `json:"request_id"`
	Command   Command         `json:"command"`
}

type ResponseEnvelope struct {
	RequestID model.RequestID `json:"request_id"`
	Response  Response        `json:"response"`
}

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

func validWireRef(v string) bool {
	return len(v) > 0 && len(v) <= 512 && !codec.HasControlRune(v)
}
