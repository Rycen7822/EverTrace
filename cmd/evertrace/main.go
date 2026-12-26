//go:build linux

package main

import (
	"context"
	"io"
	"log"
	"log/slog"
	"os"

	"evertrace/app/cli"
	"evertrace/core/buildinfo"
)

func main() {

	log.SetOutput(io.Discard)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))

	os.Exit(run(context.Background(), os.Args[1:], newProductionDeps(os.Stdin, os.Stdout, os.Stderr)))
}

func run(ctx context.Context, args []string, deps cli.Deps) int {
	return cli.Run(ctx, args, deps)
}

func newProductionDeps(stdin io.Reader, stdout, stderr io.Writer) cli.Deps {
	return newProductionDepsWithEnv(stdin, stdout, stderr, buildinfo.Version, os.LookupEnv)
}

func newProductionDepsWithEnv(
	stdin io.Reader,
	stdout, stderr io.Writer,
	buildVersion string,
	lookupEnv func(string) (string, bool),
) cli.Deps {
	if buildVersion == "" {
		buildVersion = buildinfo.Version
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	return cli.Deps{
		Stdin:          stdin,
		Stdout:         stdout,
		Stderr:         stderr,
		LookupEnv:      lookupEnv,
		Environ:        os.Environ,
		ExecutablePath: os.Executable,
		BuildVersion:   buildVersion,
	}
}
