package vector

import (
	"fmt"
	"math"
	"unsafe"
)

const sq8MaxInt = 127.0

// Quantize validates vec (rejecting empty, NaN, Inf, and zero-norm vectors),
// L2-normalizes it to unit length, and performs per-vector symmetric int8
// quantization:
//
//	scale_f32 = max(|v_hat|) / 127.0
//	vec_sq8[i] = int8(round(v_hat[i] / scale_f32))  in [-127, 127]
func Quantize(vec []float32) (scale float32, q []int8, err error) {
	if len(vec) == 0 {
		return 0, nil, ErrInvalidVector
	}
	q = make([]int8, len(vec))
	scale, err = QuantizeInto(q, vec)
	if err != nil {
		return 0, nil, err
	}
	return scale, q, nil
}

// QuantizeInto writes the symmetric SQ8 representation of vec into dst (which
// must have length == len(vec)) and returns scale_f32.
func QuantizeInto(dst []int8, vec []float32) (float32, error) {
	n := len(vec)
	if n == 0 {
		return 0, ErrInvalidVector
	}
	if len(dst) != n {
		return 0, fmt.Errorf("%w: dst=%d vec=%d", ErrDimensionMismatch, len(dst), n)
	}

	// Accumulate squared L2 norm and raw max(|v|) in float64.
	// Since max finite float32 is ~3.4e38, x^2 <= ~1.16e77 << max float64 (~1.8e308),
	// and min positive subnormal float32 is ~1.4e-45 -> x^2 ~ 2e-90 >> min float64 (~2.2e-308),
	// so float64 sumSq never overflows or underflows for any finite non-zero float32 slice.
	var sumSq float64
	var rawMaxAbs float64
	for _, x := range vec {
		xf := float64(x)
		if math.IsNaN(xf) || math.IsInf(xf, 0) {
			return 0, ErrInvalidVector
		}
		sumSq += xf * xf
		if ax := math.Abs(xf); ax > rawMaxAbs {
			rawMaxAbs = ax
		}
	}
	if sumSq == 0 || rawMaxAbs == 0 || math.IsNaN(sumSq) || math.IsInf(sumSq, 0) {
		return 0, ErrZeroNorm
	}

	invNorm := 1.0 / math.Sqrt(sumSq)
	unitMaxAbs := rawMaxAbs * invNorm
	scaleF32 := float32(unitMaxAbs / sq8MaxInt)
	if scaleF32 <= 0 || math.IsNaN(float64(scaleF32)) || math.IsInf(float64(scaleF32), 0) {
		return 0, ErrInvalidVector
	}

	// Calibrate quantization factor to the exact float32 scale persisted in SQLite.
	factor := invNorm / float64(scaleF32)
	for i, x := range vec {
		v := math.Round(float64(x) * factor)
		if v > sq8MaxInt {
			v = sq8MaxInt
		} else if v < -sq8MaxInt {
			v = -sq8MaxInt
		}
		dst[i] = int8(v)
	}
	return scaleF32, nil
}

// CosineFloat32 computes exact float32 cosine similarity in float64 precision.
// Rejects empty, mismatched length, NaN/Inf, and zero-norm vectors.
func CosineFloat32(a, b []float32) (float32, error) {
	if len(a) == 0 || len(b) == 0 {
		return 0, ErrInvalidVector
	}
	if len(a) != len(b) {
		return 0, fmt.Errorf("%w: a=%d b=%d", ErrDimensionMismatch, len(a), len(b))
	}
	var dot, normA, normB float64
	for i := range a {
		af := float64(a[i])
		bf := float64(b[i])
		if math.IsNaN(af) || math.IsInf(af, 0) || math.IsNaN(bf) || math.IsInf(bf, 0) {
			return 0, ErrInvalidVector
		}
		dot += af * bf
		normA += af * af
		normB += bf * bf
	}
	if normA == 0 || normB == 0 {
		return 0, ErrZeroNorm
	}
	cos := dot / math.Sqrt(normA*normB)
	if cos > 1.0 {
		cos = 1.0
	} else if cos < -1.0 {
		cos = -1.0
	}
	return float32(cos), nil
}

// int8SliceAsBytes returns a zero-copy []byte view over a non-empty []int8.
func int8SliceAsBytes(s []int8) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(s))), len(s))
}

// clampCosine clamps a cosine similarity estimate into [-1.0, 1.0].
func clampCosine(v float64) float32 {
	if v > 1.0 {
		return 1.0
	}
	if v < -1.0 {
		return -1.0
	}
	return float32(v)
}
