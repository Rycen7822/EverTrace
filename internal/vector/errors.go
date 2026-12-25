package vector

import "errors"

var (
	// ErrInvalidInput indicates invalid arguments such as an empty model name,
	// empty doc_id, or zero dimension.
	ErrInvalidInput = errors.New("vector: invalid input")

	// ErrInvalidVector indicates a malformed vector (empty, NaN, or Inf).
	ErrInvalidVector = errors.New("vector: invalid vector")

	// ErrZeroNorm indicates a vector whose L2 norm is zero and therefore cannot
	// be L2-normalized for cosine similarity.
	ErrZeroNorm = errors.New("vector: zero-norm vector")

	// ErrDimensionMismatch indicates a vector whose length does not match the
	// expected embedding dimension.
	ErrDimensionMismatch = errors.New("vector: dimension mismatch")

	// ErrNilConn indicates a nil *sqlite3.Conn was passed to a persistence method.
	ErrNilConn = errors.New("vector: nil sqlite3 connection")

	// ErrStoreMetaMissing indicates store_meta row id=1 does not exist.
	ErrStoreMetaMissing = errors.New("vector: store_meta row id=1 not found")

	// ErrCorruptVector indicates persisted search_vectors data violates invariants
	// (e.g., invalid scale or vec_sq8 byte length mismatch).
	ErrCorruptVector = errors.New("vector: corrupt persisted vector")
)
