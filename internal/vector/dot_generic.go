package vector

// dotInt8 computes the exact int32 dot product of two equal-length int8 slices.
// Dispatches to the fastest available zero-CGO implementation on the current CPU.
func dotInt8(a, b []int8) int32 {
	return dotInt8Generic(a, b)
}

// dotInt8Generic computes sum_i int32(a[i]) * int32(b[i]) using an 8x-unrolled,
// bounds-check-eliminated pure-Go loop.
//
// Overflow safety: for symmetric SQ8 ([-127, 127]), up to 133,144 dimensions
// cannot overflow int32; even for arbitrary int8 ([-128, 127]), up to 131,071
// dimensions cannot overflow int32 (EverTrace max dimension is 4096).
func dotInt8Generic(a, b []int8) int32 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	if n == 0 {
		return 0
	}
	a = a[:n:n]
	b = b[:n:n]

	var s0, s1, s2, s3 int32
	i := 0
	limit := n - 7
	for ; i < limit; i += 8 {
		// Hoist slice bounds check for this 8-element block once.
		ax := a[i : i+8 : i+8]
		bx := b[i : i+8 : i+8]
		s0 += int32(ax[0])*int32(bx[0]) + int32(ax[4])*int32(bx[4])
		s1 += int32(ax[1])*int32(bx[1]) + int32(ax[5])*int32(bx[5])
		s2 += int32(ax[2])*int32(bx[2]) + int32(ax[6])*int32(bx[6])
		s3 += int32(ax[3])*int32(bx[3]) + int32(ax[7])*int32(bx[7])
	}
	sum := (s0 + s1) + (s2 + s3)
	for ; i < n; i++ {
		sum += int32(a[i]) * int32(b[i])
	}
	return sum
}
