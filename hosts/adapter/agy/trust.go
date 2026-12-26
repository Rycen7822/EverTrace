package agy

import (
	"context"

	"evertrace/hosts/repo"
)

type (
	TrustStamp = repo.AgyTrustStamp
	TrustStore = repo.AgyTrustStore
)

var (
	ErrTrustInvalidFormat = repo.ErrTrustInvalidFormat
	ErrTrustUnsafePath    = repo.ErrTrustUnsafePath
	ErrTrustOversize      = repo.ErrTrustOversize
	ErrTrustDeadline      = repo.ErrTrustDeadline
	ErrTrustIO            = repo.ErrTrustIO
)

func ReadTrustStore(ctx context.Context, cliDir, configDir string) (*TrustStore, error) {
	return repo.ReadAgyTrustStore(ctx, cliDir, configDir)
}

func ProbeTrustStamp(ctx context.Context, cliDir, configDir string) (TrustStamp, []string, error) {
	return repo.ProbeAgyTrustStamp(ctx, cliDir, configDir)
}
