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

	"evertrace/core/codec"
	"evertrace/core/model"
)

var aLongTimeAgo = time.Unix(1, 0)

func EncodeFrame(v any, maxPayload int) ([]byte, error) {
	if validatable, ok := v.(interface{ Validate() error }); ok {
		if err := validatable.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFrameSerialization, err)
		}
	}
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
	if validatable, ok := dst.(interface{ Validate() error }); ok {
		if err := validatable.Validate(); err != nil {
			return fmt.Errorf("%w: %v", ErrFrameInvalidJSON, err)
		}
	}
	return nil
}

func WriteFrame(w io.Writer, v any, maxPayload int) error {
	framed, err := EncodeFrame(v, maxPayload)
	if err != nil {
		return err
	}
	return writeAll(w, framed)
}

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

func ReadFrameDeadline(conn net.Conn, maxPayload int, timeout time.Duration, dst any) error {
	return ReadFrameAtDeadline(conn, maxPayload, time.Now().Add(timeout), dst)
}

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

// ReadFrameAfterIdle waits until ctx cancels for byte 0, then enforces frameTimeout for the remaining frame;
// returns ctx.Err() on idle cancel.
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
