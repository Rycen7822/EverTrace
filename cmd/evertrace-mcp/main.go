//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"evertrace/core/buildinfo"
	"evertrace/edge/mcpstdio"
)

func main() {

	log.SetOutput(io.Discard)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	// Convert broken stdout pipe into EPIPE errors so deferred UDS cleanup runs
	// and McpReturned is never transmitted after a failed stdout flush.
	signal.Ignore(syscall.SIGPIPE)

	parsed, err := mcpstdio.ParseMCPArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "evertrace: %v\n", err)
		os.Exit(2)
	}
	if parsed.Version {
		if _, err := fmt.Fprintf(os.Stdout, "evertrace-mcp %s\n", buildinfo.Version); err != nil {
			os.Exit(2)
		}
		return
	}

	if err := mcpstdio.RunStdio(context.Background(), parsed.ConfigPath); err != nil {
		fmt.Fprintf(os.Stderr, "evertrace: %v\n", err)
		os.Exit(2)
	}
}
