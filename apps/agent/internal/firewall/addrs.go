package firewall

import (
	"math/bits"
	"net/netip"
	"sort"
)

// u128 is an IP address as a 128-bit integer (IPv4 in the low 32 bits).
type u128 struct{ hi, lo uint64 }

func (a u128) cmp(b u128) int {
	switch {
	case a.hi < b.hi:
		return -1
	case a.hi > b.hi:
		return 1
	case a.lo < b.lo:
		return -1
	case a.lo > b.lo:
		return 1
	}
	return 0
}

func (a u128) add1() (u128, bool) {
	lo, c := bits.Add64(a.lo, 1, 0)
	hi, c2 := bits.Add64(a.hi, 0, c)
	return u128{hi, lo}, c2 != 0
}

func (a u128) sub(b u128) u128 {
	lo, br := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, br)
	return u128{hi, lo}
}

func (a u128) trailingZeros() int {
	if a.lo != 0 {
		return bits.TrailingZeros64(a.lo)
	}
	if a.hi != 0 {
		return 64 + bits.TrailingZeros64(a.hi)
	}
	return 128
}

// mask returns 2^n - 1.
func mask(n int) u128 {
	switch {
	case n <= 0:
		return u128{}
	case n < 64:
		return u128{0, 1<<uint(n) - 1}
	case n == 64:
		return u128{0, ^uint64(0)}
	case n < 128:
		return u128{1<<uint(n-64) - 1, ^uint64(0)}
	}
	return u128{^uint64(0), ^uint64(0)}
}

func (a u128) or(b u128) u128 { return u128{a.hi | b.hi, a.lo | b.lo} }

func addrToU(a netip.Addr) u128 {
	if a.Is4() {
		b := a.As4()
		return u128{0, uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])}
	}
	b := a.As16()
	var u u128
	for i := 0; i < 8; i++ {
		u.hi = u.hi<<8 | uint64(b[i])
		u.lo = u.lo<<8 | uint64(b[8+i])
	}
	return u
}

func uToAddr(u u128, v4 bool) netip.Addr {
	if v4 {
		x := uint32(u.lo)
		return netip.AddrFrom4([4]byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)})
	}
	var b [16]byte
	for i := 0; i < 8; i++ {
		b[7-i] = byte(u.hi >> (8 * uint(i)))
		b[15-i] = byte(u.lo >> (8 * uint(i)))
	}
	return netip.AddrFrom16(b)
}

type ival struct{ lo, hi u128 }

func prefixIval(p netip.Prefix) ival {
	lo := addrToU(p.Masked().Addr())
	host := p.Addr().BitLen() - p.Bits()
	return ival{lo, lo.or(mask(host))}
}

// mergeIvals sorts and merges overlapping or adjacent intervals.
func mergeIvals(in []ival) []ival {
	sort.Slice(in, func(i, j int) bool { return in[i].lo.cmp(in[j].lo) < 0 })
	var out []ival
	for _, iv := range in {
		if n := len(out); n > 0 {
			next, overflow := out[n-1].hi.add1()
			if overflow || iv.lo.cmp(next) <= 0 {
				if iv.hi.cmp(out[n-1].hi) > 0 {
					out[n-1].hi = iv.hi
				}
				continue
			}
		}
		out = append(out, iv)
	}
	return out
}

// ivalPrefixes decomposes [lo, hi] into the minimal list of CIDR blocks.
func ivalPrefixes(iv ival, v4 bool) []netip.Prefix {
	width := 128
	if v4 {
		width = 32
	}
	var out []netip.Prefix
	lo := iv.lo
	for lo.cmp(iv.hi) <= 0 {
		// largest aligned block starting at lo that does not pass hi
		size := lo.trailingZeros()
		if size > width {
			size = width
		}
		span := iv.hi.sub(lo) // count - 1
		for size > 0 && mask(size).cmp(span) > 0 {
			size--
		}
		out = append(out, netip.PrefixFrom(uToAddr(lo, v4), width-size))
		end := lo.or(mask(size))
		next, overflow := end.add1()
		if overflow || (v4 && next.lo > 0xffffffff) {
			break
		}
		lo = next
	}
	return out
}

// canonicalPrefixes merges a prefix list per family into the minimal sorted CIDR cover (IPv4 first).
func canonicalPrefixes(ps []netip.Prefix) []netip.Prefix {
	var v4, v6 []ival
	for _, p := range ps {
		if p.Addr().Is4() {
			v4 = append(v4, prefixIval(p))
		} else {
			v6 = append(v6, prefixIval(p))
		}
	}
	var out []netip.Prefix
	for _, iv := range mergeIvals(v4) {
		out = append(out, ivalPrefixes(iv, true)...)
	}
	for _, iv := range mergeIvals(v6) {
		out = append(out, ivalPrefixes(iv, false)...)
	}
	return out
}

func canonicalAddresses(ps []netip.Prefix) []Address {
	var out []Address
	for _, p := range canonicalPrefixes(ps) {
		out = append(out, Address{Kind: "cidr", Value: p.String()})
	}
	return out
}

// rangePrefixes converts an inclusive address range (nft prints merged non-aligned sets as ranges).
func rangePrefixes(a, b netip.Addr) []netip.Prefix {
	if a.Is4() != b.Is4() || addrToU(b).cmp(addrToU(a)) < 0 {
		return nil
	}
	return ivalPrefixes(ival{addrToU(a), addrToU(b)}, a.Is4())
}

// splitFamilies splits canonical addresses into IPv4 / IPv6 prefixes (any → both nil, isAny true).
func splitFamilies(l []Address) (v4, v6 []netip.Prefix, isAny bool) {
	if IsAny(l) {
		return nil, nil, true
	}
	for _, a := range l {
		p, err := netip.ParsePrefix(a.Value)
		if err != nil {
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return
}
