package vector

import (
	"fmt"
	"math"
	"unsafe"
)

const sq8MaxInt = 127.0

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

func QuantizeInto(dst []int8, vec []float32) (float32, error) {
	n := len(vec)
	if n == 0 {
		return 0, ErrInvalidVector
	}
	if len(dst) != n {
		return 0, fmt.Errorf("%w: dst=%d vec=%d", ErrDimensionMismatch, len(dst), n)
	}

	// IEEE-754 float64 squares every finite non-zero float32 (1.4e-45..3.4e38 -> 2e-90..1.2e77)
	// without overflow or underflow, avoiding two-pass rescaling.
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

func int8SliceAsBytes(s []int8) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(s))), len(s))
}

func clampCosine(v float64) float32 {
	if v > 1.0 {
		return 1.0
	}
	if v < -1.0 {
		return -1.0
	}
	return float32(v)
}
