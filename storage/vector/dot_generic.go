package vector

func dotInt8(a, b []int8) int32 {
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
