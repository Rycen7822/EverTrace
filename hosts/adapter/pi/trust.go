package pi

import (
	"evertrace/core/security"
	"evertrace/hosts/repo"
)

var (
	ErrTrustInvalidFormat = repo.ErrTrustInvalidFormat
	ErrTrustUnsafePath    = repo.ErrTrustUnsafePath
	ErrTrustOversize      = repo.ErrTrustOversize
	ErrTrustIO            = repo.ErrTrustIO
)

type TrustDecision = repo.PiTrustDecision

const (
	TrustExplicitTrue  = repo.PiExplicitTrue
	TrustExplicitFalse = repo.PiExplicitFalse
	TrustExplicitNull  = repo.PiExplicitNull
	TrustAbsent        = repo.PiAbsent
)

type ProjectTrustEvidence = repo.PiProjectTrustEvidence

type TrustStore = repo.PiTrustStore

func ParseTrustStore(data []byte) (*TrustStore, error) {
	return repo.ParsePiTrustStore(data)
}

func ReadTrustStore(agentDir string) (*TrustStore, *security.FileIdentity, []byte, error) {
	return repo.ReadPiTrustStore(agentDir)
}
