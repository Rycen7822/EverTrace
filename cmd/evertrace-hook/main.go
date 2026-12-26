//go:build linux

package main

import (
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"evertrace/core/buildinfo"
	"evertrace/edge/hook"
)

func main() {
	log.SetOutput(io.Discard)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	signal.Ignore(syscall.SIGPIPE)

	args := os.Args[1:]
	if len(args) == 1 && args[0] == "--version" {
		_, _ = fmt.Fprintf(os.Stdout, "evertrace-hook %s\n", buildinfo.Version)
		return
	}

	_ = hook.Run(args, os.Stdin, hook.PassthroughWriter{Writer: os.Stdout})
}
