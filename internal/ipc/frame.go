package ipc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"time"
	"unicode/utf8"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

var aLongTimeAgo = time.Unix(1, 0)

// EncodeFrame serializes v canonically and prepends its 4-byte big-endian length.
func EncodeFrame(v any, maxPayload int) ([]byte, error) {
	payload, err := codec.MarshalCanonical(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFrameSerialization, err)
	}
	if len(payload) > maxPayload || uint64(len(payload)) > math.MaxUint32 {
		return nil, ErrFrameOversize
	}
	framed := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(framed[:4], uint32(len(payload)))
	copy(framed[4:], payload)
	return framed, nil
}

// DecodeFrame validates and strictly decodes a single complete 4B-BE framed JSON payload.
func DecodeFrame(framed []byte, maxPayload int, dst any) error {
	if len(framed) < 4 {
		return ErrFrameClosed
	}
	length := binary.BigEndian.Uint32(framed[:4])
	if int(length) > maxPayload {
		return ErrFrameOversize
	}
	if len(framed)-4 != int(length) {
		return ErrFrameClosed
	}
	return decodePayload(framed[4:], dst)
}

func decodePayload(payload []byte, dst any) error {
	if !utf8.Valid(payload) {
		return ErrFrameInvalidUTF8
	}
	if err := codec.UnmarshalStrict(payload, dst); err != nil {
		if errors.Is(err, codec.ErrInvalidUTF8) {
			return fmt.Errorf("%w: %v", ErrFrameInvalidUTF8, err)
		}
		return fmt.Errorf("%w: %v", ErrFrameInvalidJSON, err)
	}
	return nil
}

// WriteFrame writes a single 4B-BE framed canonical JSON message to w.
func WriteFrame(w io.Writer, v any, maxPayload int) error {
	framed, err := EncodeFrame(v, maxPayload)
	if err != nil {
		return err
	}
	return writeAll(w, framed)
}

// WriteFrameDeadline writes a single framed message to conn within timeout.
func WriteFrameDeadline(conn net.Conn, v any, maxPayload int, timeout time.Duration) error {
	framed, err := EncodeFrame(v, maxPayload)
	if err != nil {
		return err
	}
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	err = writeAll(conn, framed)
	_ = conn.SetWriteDeadline(time.Time{})
	return mapNetFrameErr(err, false)
}

// WriteFrameAtDeadline writes a single framed message before an absolute deadline.
func WriteFrameAtDeadline(conn net.Conn, v any, maxPayload int, deadline time.Time) error {
	if !deadline.After(time.Now()) {
		return ErrFrameTimeout
	}
	framed, err := EncodeFrame(v, maxPayload)
	if err != nil {
		return err
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	err = writeAll(conn, framed)
	_ = conn.SetWriteDeadline(time.Time{})
	return mapNetFrameErr(err, false)
}

// ReadFrame reads and strictly decodes a single framed message from r.
func ReadFrame(r io.Reader, maxPayload int, dst any) error {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return mapNetFrameErr(err, true)
	}
	length := binary.BigEndian.Uint32(prefix[:])
	if int(length) > maxPayload {
		return ErrFrameOversize
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return mapNetFrameErr(err, true)
	}
	return decodePayload(payload, dst)
}

// ReadFrameDeadline reads a single framed message from conn within timeout.
func ReadFrameDeadline(conn net.Conn, maxPayload int, timeout time.Duration, dst any) error {
	return ReadFrameAtDeadline(conn, maxPayload, time.Now().Add(timeout), dst)
}

// ReadFrameAtDeadline reads a single framed message from conn before an absolute deadline.
func ReadFrameAtDeadline(conn net.Conn, maxPayload int, deadline time.Time, dst any) error {
	if !deadline.After(time.Now()) {
		return ErrFrameTimeout
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	err := ReadFrame(conn, maxPayload, dst)
	_ = conn.SetReadDeadline(time.Time{})
	return err
}

// ReadFrameAfterIdle waits indefinitely (until ctx cancels) for byte 0 of the
// next frame, then enforces frameTimeout for the remaining 3 length bytes and
// the full payload. Returns ctx.Err() if cancelled while idle before byte 0.
func ReadFrameAfterIdle(
	ctx context.Context,
	conn net.Conn,
	maxPayload int,
	frameTimeout time.Duration,
	dst any,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var (
		mu     sync.Mutex
		inIdle = true
	)
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() {
		mu.Lock()
		if inIdle {
			_ = conn.SetReadDeadline(aLongTimeAgo)
		}
		mu.Unlock()
	})

	var prefix [4]byte
	n, err := conn.Read(prefix[:1])

	mu.Lock()
	inIdle = false
	mu.Unlock()
	stop()

	if err != nil {
		_ = conn.SetReadDeadline(time.Time{})
		if n == 0 && ctx.Err() != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return ctx.Err()
			}
		}
		return mapNetFrameErr(err, true)
	}
	if n != 1 {
		_ = conn.SetReadDeadline(time.Time{})
		return ErrFrameClosed
	}

	// Byte 0 arrived: enforce frameTimeout across the remaining header and payload.
	deadline := time.Now().Add(frameTimeout)
	if err := conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	if _, err := io.ReadFull(conn, prefix[1:]); err != nil {
		return mapNetFrameErr(err, true)
	}
	length := binary.BigEndian.Uint32(prefix[:])
	if int(length) > maxPayload {
		return ErrFrameOversize
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return mapNetFrameErr(err, true)
	}
	return decodePayload(payload, dst)
}

func writeAll(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}

func mapNetFrameErr(err error, isRead bool) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrFrameClosed) ||
		errors.Is(err, ErrFrameInvalidJSON) ||
		errors.Is(err, ErrFrameInvalidUTF8) ||
		errors.Is(err, ErrFrameOversize) ||
		errors.Is(err, ErrFrameSerialization) ||
		errors.Is(err, ErrFrameTimeout) {
		return err
	}
	if isRead && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return ErrFrameClosed
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ErrFrameTimeout
	}
	return err
}

func frameErrorCode(err error) model.ErrorCode {
	if errors.Is(err, ErrFrameOversize) {
		return model.ErrorResourceExhausted
	}
	return model.ErrorInvalidInput
}
