package model

import (
	"errors"
	"fmt"
)

type ErrorCode string

const (
	ErrorInvalidInput        ErrorCode = "invalid_input"
	ErrorScopeUnresolved     ErrorCode = "scope_unresolved"
	ErrorConflict            ErrorCode = "conflict"
	ErrorNotFound            ErrorCode = "not_found"
	ErrorUntrusted           ErrorCode = "untrusted"
	ErrorDegradedIndex       ErrorCode = "degraded_index"
	ErrorPendingImport       ErrorCode = "pending_import"
	ErrorResourceExhausted   ErrorCode = "resource_exhausted"
	ErrorProtocolMismatch    ErrorCode = "protocol_mismatch"
	ErrorMaintenanceMode     ErrorCode = "maintenance_mode"
	ErrorIdempotencyConflict ErrorCode = "idempotency_conflict"
	ErrorStoreCorrupt        ErrorCode = "store_corrupt"
	ErrorInternal            ErrorCode = "internal"
)

var AllErrorCodes = [13]ErrorCode{
	ErrorInvalidInput,
	ErrorScopeUnresolved,
	ErrorConflict,
	ErrorNotFound,
	ErrorUntrusted,
	ErrorDegradedIndex,
	ErrorPendingImport,
	ErrorResourceExhausted,
	ErrorProtocolMismatch,
	ErrorMaintenanceMode,
	ErrorIdempotencyConflict,
	ErrorStoreCorrupt,
	ErrorInternal,
}

var ErrUnknownErrorCode = errors.New("model: unknown error code")

func (c ErrorCode) String() string { return string(c) }

func (c ErrorCode) Valid() bool {
	switch c {
	case ErrorInvalidInput,
		ErrorScopeUnresolved,
		ErrorConflict,
		ErrorNotFound,
		ErrorUntrusted,
		ErrorDegradedIndex,
		ErrorPendingImport,
		ErrorResourceExhausted,
		ErrorProtocolMismatch,
		ErrorMaintenanceMode,
		ErrorIdempotencyConflict,
		ErrorStoreCorrupt,
		ErrorInternal:
		return true
	default:
		return false
	}
}

func ParseErrorCode(s string) (ErrorCode, error) {
	c := ErrorCode(s)
	if !c.Valid() {
		return "", fmt.Errorf("%w: %q", ErrUnknownErrorCode, s)
	}
	return c, nil
}

func (c ErrorCode) MarshalText() ([]byte, error) {
	if !c.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrUnknownErrorCode, string(c))
	}
	return []byte(c), nil
}

func (c *ErrorCode) UnmarshalText(text []byte) error {
	parsed, err := ParseErrorCode(string(text))
	if err != nil {
		return err
	}
	*c = parsed
	return nil
}

type DomainError struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
}

func NewError(code ErrorCode, msg string) *DomainError {
	if !code.Valid() {
		code = ErrorInternal
	}
	return &DomainError{Code: code, Message: msg}
}

func (e *DomainError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message == "" {
		return string(e.Code)
	}
	return string(e.Code) + ": " + e.Message
}
