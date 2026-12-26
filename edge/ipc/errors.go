package ipc

import (
	"errors"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/core/model"
	"evertrace/core/security"
)

const (
	ProtocolVersion uint32 = 1

	MaxFrameBytes = 1 << 20

	MaxBuildIDBytes = 128

	DefaultFrameTimeout = 2 * time.Second

	DefaultWebReadTimeout = 8 * time.Second

	DefaultConnectionLimit = 32

	ShutdownGrace = 2 * time.Second

	MaxPendingMcpReturns = 64

	HumanPageLimit uint16 = 64

	MaxRecoveryBarrierTargetPaths = 256

	SocketFilename = "evertraced-v1.sock"

	SocketRelPath = "runtime/" + SocketFilename
)

var (
	ErrFrameClosed        = errors.New("ipc: connection closed")
	ErrFrameInvalidJSON   = errors.New("ipc: frame contains invalid JSON")
	ErrFrameInvalidUTF8   = errors.New("ipc: frame contains invalid UTF-8")
	ErrFrameOversize      = errors.New("ipc: frame exceeds negotiated limit")
	ErrFrameSerialization = errors.New("ipc: frame serialization failed")
	ErrFrameTimeout       = errors.New("ipc: frame I/O timed out")

	ErrAlreadyRunning          = errors.New("ipc: daemon is already running")
	ErrServerStopping          = errors.New("ipc: daemon is stopping")
	ErrUnexpectedMessage       = errors.New("ipc: unexpected protocol message")
	ErrInvalidBuildID          = errors.New("ipc: build identifier is invalid")
	ErrInvalidNegotiation      = errors.New("ipc: peer returned invalid frame negotiation")
	ErrInvalidRuntimeDirectory = errors.New("ipc: runtime directory is not a private owned 0700 directory")
	ErrInvalidSocket           = errors.New("ipc: socket is not a private owned 0600 Unix socket")
	ErrSocketReplaced          = errors.New("ipc: socket was replaced")
	ErrRequestIDMismatch       = errors.New("ipc: response request ID does not match")
	ErrUnresolvedDataDir       = errors.New("ipc: data directory could not be resolved")
	ErrInvalidHealth           = errors.New("ipc: peer returned invalid health data")
	ErrInvalidRecoveryTerminal = errors.New("ipc: peer returned invalid recovery terminal data")
	ErrNotAdmitted             = errors.New("ipc: request was not admitted")
	ErrTimeout                 = errors.New("ipc: operation timed out")
)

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
	if len(p) == 0 || len(p) > maxBytes || !utf8.ValidString(p) || hasControlChars(p) {
		return false
	}
	_, err := security.ValidateLexicalAbsolutePath(p)
	return err == nil
}
