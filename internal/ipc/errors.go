package ipc

import (
	"errors"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/model"
)

const (
	// ProtocolVersion is the closed wire protocol version.
	ProtocolVersion uint32 = 1

	// MaxFrameBytes is the hard 1 MiB ceiling on a single framed UTF-8 JSON payload.
	MaxFrameBytes = 1 << 20
	// MaxFrameSize aliases MaxFrameBytes for spec readability.
	MaxFrameSize = MaxFrameBytes

	// MaxBuildIDBytes caps handshake build identifiers.
	MaxBuildIDBytes = 128

	// DefaultFrameTimeout is the per-frame active read/write deadline (2s).
	DefaultFrameTimeout = 2 * time.Second

	// DefaultWebReadTimeout caps cancellable read RPCs (8s).
	DefaultWebReadTimeout = 8 * time.Second

	// DefaultConnectionLimit caps concurrent UDS connections.
	DefaultConnectionLimit = 32

	// ShutdownGrace is the bounded drain period after pushing ServerStopping.
	ShutdownGrace = 2 * time.Second

	// MaxPendingMcpReturns caps per-connection FIFO procedure return receipts.
	MaxPendingMcpReturns = 64

	// HumanPageLimit is the closed upper bound on governance page sizes.
	HumanPageLimit uint16 = 64

	// MaxRecoveryBarrierTargetPaths caps explicit target paths in RecoveryBarrierLocator.
	MaxRecoveryBarrierTargetPaths = 256

	// SocketFilename is the daemon Unix-domain socket basename.
	SocketFilename = "evertraced-v1.sock"

	// SocketRelPath is the daemon UDS path relative to canonical data_dir.
	SocketRelPath = "runtime/" + SocketFilename
)

var (
	// Frame errors.
	ErrFrameClosed        = errors.New("ipc: connection closed")
	ErrFrameInvalidJSON   = errors.New("ipc: frame contains invalid JSON")
	ErrFrameInvalidUTF8   = errors.New("ipc: frame contains invalid UTF-8")
	ErrFrameOversize      = errors.New("ipc: frame exceeds negotiated limit")
	ErrFrameSerialization = errors.New("ipc: frame serialization failed")
	ErrFrameTimeout       = errors.New("ipc: frame I/O timed out")

	// Protocol and lifecycle errors.
	ErrAlreadyRunning          = errors.New("ipc: daemon is already running")
	ErrHandshakeRequired       = errors.New("ipc: handshake required")
	ErrUnexpectedHandshake     = errors.New("ipc: unexpected handshake")
	ErrUnexpectedMessage       = errors.New("ipc: unexpected protocol message")
	ErrVersionMismatch         = errors.New("ipc: protocol version mismatch")
	ErrInvalidBuildID          = errors.New("ipc: build identifier is invalid")
	ErrInvalidNegotiation      = errors.New("ipc: peer returned invalid frame negotiation")
	ErrInvalidRuntimeDirectory = errors.New("ipc: runtime directory is not a private owned 0700 directory")
	ErrInvalidSocket           = errors.New("ipc: socket is not a private owned 0600 Unix socket")
	ErrSocketReplaced          = errors.New("ipc: socket was replaced")
	ErrRequestIDMismatch       = errors.New("ipc: response request ID does not match")
	ErrIdentityUnavailable     = errors.New("ipc: peer identity unavailable or unauthorized")
	ErrUnresolvedDataDir       = errors.New("ipc: data directory could not be resolved")
	ErrInvalidHealth           = errors.New("ipc: peer returned invalid health data")
	ErrInvalidRecoveryTerminal = errors.New("ipc: peer returned invalid recovery terminal data")
	ErrInvalidRecoveryAction   = errors.New("ipc: peer returned invalid recovery action data")
	ErrNotAdmitted             = errors.New("ipc: request was not admitted")
	ErrTimeout                 = errors.New("ipc: operation timed out")
)

// WireError is the closed wire error envelope body sent by the daemon.
type WireError struct {
	Code      model.ErrorCode  `json:"code"`
	RequestID *model.RequestID `json:"request_id,omitempty"`
}

func (e WireError) Error() string {
	if e.RequestID != nil {
		return fmt.Sprintf("ipc: wire error %s (request_id=%s)", e.Code, *e.RequestID)
	}
	return fmt.Sprintf("ipc: wire error %s", e.Code)
}

// Validate checks that WireError carries a valid closed ErrorCode and optional UUIDv7 RequestID.
func (e WireError) Validate() error {
	if !e.Code.Valid() {
		return ErrFrameInvalidJSON
	}
	if e.RequestID != nil {
		if err := e.RequestID.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// ErrorCodeOf extracts the closed model.ErrorCode from a WireError or *model.DomainError.
func ErrorCodeOf(err error) (model.ErrorCode, bool) {
	var we WireError
	if errors.As(err, &we) && we.Code.Valid() {
		return we.Code, true
	}
	var wePtr *WireError
	if errors.As(err, &wePtr) && wePtr != nil && wePtr.Code.Valid() {
		return wePtr.Code, true
	}
	var de *model.DomainError
	if errors.As(err, &de) && de != nil && de.Code.Valid() {
		return de.Code, true
	}
	return "", false
}

// ValidBuildID checks that build_id is non-empty, <= 128 UTF-8 bytes, and free of control chars.
func ValidBuildID(value string) bool {
	return len(value) > 0 && len(value) <= MaxBuildIDBytes && utf8.ValidString(value) && !hasControlChars(value)
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isValidLexicalAbsPath(p string, maxBytes int) bool {
	if len(p) == 0 || len(p) > maxBytes || p[0] != '/' || !utf8.ValidString(p) || hasControlChars(p) {
		return false
	}
	// Reject "." and ".." path segments without allocating.
	i := 1
	for i <= len(p) {
		j := i
		for j < len(p) && p[j] != '/' {
			j++
		}
		seg := p[i:j]
		if seg == "." || seg == ".." {
			return false
		}
		i = j + 1
	}
	return true
}
