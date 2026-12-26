package adapter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unicode/utf8"

	"evertrace/core/security"
	"evertrace/edge/wire"
	"golang.org/x/sys/unix"
)

const (
	defaultProbeCmdTimeout = 3 * time.Second
	defaultProbeMaxBytes   = 16 * 1024
)

func ValidatePackageBinary(path string) (unix.Stat_t, error) {
	uid, st, err := validateExecAncestors(path)
	if err != nil {
		return unix.Stat_t{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG ||
		(st.Uid != 0 && st.Uid != uid) ||
		st.Mode&0o022 != 0 ||
		st.Mode&0o111 == 0 {
		return unix.Stat_t{}, ErrInstallInvalidType
	}
	return st, nil
}

func ValidateHostExecutable(path string) (string, error) {
	uid, st, err := validateExecAncestors(path)
	if err != nil {
		return "", err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		if st.Uid != 0 && st.Uid != uid {
			return "", ErrInstallInvalidPermissions
		}
		canonical, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", ErrInstallIO
		}
		if _, err := ValidatePackageBinary(canonical); err != nil {
			return "", err
		}
		return canonical, nil
	}
	if _, err := ValidatePackageBinary(path); err != nil {
		return "", err
	}
	return path, nil
}

func validateExecAncestors(path string) (uint32, unix.Stat_t, error) {
	parts, err := security.ValidateLexicalAbsolutePath(path)
	if err != nil || len(parts) == 0 {
		return 0, unix.Stat_t{}, ErrInstallInvalidType
	}
	uid := uint32(os.Geteuid())
	cur := "/"
	for _, comp := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, comp)
		var st unix.Stat_t
		if err := security.FstatatNoEINTR(unix.AT_FDCWD, cur, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return 0, unix.Stat_t{}, ErrInstallIO
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return 0, unix.Stat_t{}, ErrInstallInvalidType
		}
	}
	var parentSt unix.Stat_t
	if err := security.FstatatNoEINTR(unix.AT_FDCWD, filepath.Dir(path), &parentSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, unix.Stat_t{}, ErrInstallIO
	}
	if (parentSt.Uid != 0 && parentSt.Uid != uid) || parentSt.Mode&0o022 != 0 {
		return 0, unix.Stat_t{}, ErrInstallInvalidPermissions
	}
	var st unix.Stat_t
	if err := security.FstatatNoEINTR(unix.AT_FDCWD, path, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, unix.Stat_t{}, ErrInstallIO
	}
	return uid, st, nil
}

func ValidateOptionalUserDir(dir string) error {
	normalized, ok := wire.NormalizeLexicalAbsolute(dir)
	if !ok {
		return ErrInstallInvalidType
	}
	uid := uint32(os.Geteuid())
	cur := normalized
	for {
		var st unix.Stat_t
		err := security.FstatatNoEINTR(unix.AT_FDCWD, cur, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return ErrInstallInvalidType
			}
			if cur == normalized && (st.Uid != uid || st.Mode&0o022 != 0) {
				return ErrInstallInvalidPermissions
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return ErrInstallIO
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

type ProbeCommandOpts struct {
	Timeout        time.Duration // defaults to 3s when <= 0
	MaxBytes       int           // defaults to 16 KiB when <= 0
	ExtraEnv       []string
	CombineStderr  bool
	FailOnOverflow bool // kill child and return ErrInstallResourceExhausted when output > MaxBytes
	RequireUTF8    bool
	TimeoutErr     error // error returned on context timeout/cancel (defaults to ErrInstallResourceExhausted)
}

type boundedDrainWriter struct {
	buf   bytes.Buffer
	limit int
}

func (w *boundedDrainWriter) Write(p []byte) (int, error) {
	rem := w.limit - w.buf.Len()
	if rem > 0 {
		n := min(len(p), rem)
		_, _ = w.buf.Write(p[:n])
	}
	// Drain excess bytes without blocking the child pipe so Wait completes cleanly.
	return len(p), nil
}

func RunBoundedProbeCommand(ctx context.Context, exe string, args []string, opts ProbeCommandOpts) (int, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultProbeCmdTimeout
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultProbeMaxBytes
	}
	timeoutErr := opts.TimeoutErr
	if timeoutErr == nil {
		timeoutErr = ErrInstallResourceExhausted
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if deadline, has := ctx.Deadline(); !has || time.Until(deadline) > timeout {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(runCtx, exe, args...)
	cmd.Stdin = nil
	if len(opts.ExtraEnv) > 0 {
		cmd.Env = append(os.Environ(), opts.ExtraEnv...)
	}

	var (
		outBytes []byte
		waitErr  error
	)
	if !opts.FailOnOverflow {
		out := &boundedDrainWriter{limit: maxBytes}
		cmd.Stdout = out
		if opts.CombineStderr {
			cmd.Stderr = out
		} else {
			cmd.Stderr = io.Discard
		}
		waitErr = cmd.Run()
		if runCtx.Err() != nil {
			return -1, "", timeoutErr
		}
		outBytes = out.buf.Bytes()
	} else {
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return -1, "", ErrInstallIO
		}
		if opts.CombineStderr {
			cmd.Stderr = cmd.Stdout
		} else {
			cmd.Stderr = io.Discard
		}
		if err := cmd.Start(); err != nil {
			return -1, "", ErrInstallIO
		}
		var buf bytes.Buffer
		n, readErr := buf.ReadFrom(io.LimitReader(stdout, int64(maxBytes)+1))
		if n > int64(maxBytes) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return -1, "", ErrInstallResourceExhausted
		}
		waitErr = cmd.Wait()
		if runCtx.Err() != nil {
			return -1, "", timeoutErr
		}
		if readErr != nil {
			return -1, "", ErrInstallIO
		}
		outBytes = buf.Bytes()
	}

	if opts.RequireUTF8 && !utf8.Valid(outBytes) {
		return -1, "", ErrInstallInvalidType
	}
	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return -1, "", ErrInstallIO
		}
	}
	return exitCode, string(outBytes), nil
}
