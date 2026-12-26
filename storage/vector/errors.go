package vector

import "errors"

var (
	ErrInvalidInput = errors.New("vector: invalid input")

	ErrInvalidVector = errors.New("vector: invalid vector")

	ErrZeroNorm = errors.New("vector: zero-norm vector")

	ErrDimensionMismatch = errors.New("vector: dimension mismatch")

	ErrNilConn = errors.New("vector: nil sqlite3 connection")

	ErrStoreMetaMissing = errors.New("vector: store_meta row id=1 not found")

	ErrCorruptVector = errors.New("vector: corrupt persisted vector")
)
