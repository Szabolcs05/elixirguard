// Package proxyproto implements version 2 of the HAProxy PROXY protocol.
//
// The proxy prepends this header so the backend learns the real client address
// instead of seeing every player arrive from the proxy's IP. It is the only
// sanctioned way to forward a client address: the BungeeCord convention of
// stuffing the address into the Minecraft handshake is trivially spoofable by
// any client, which is why handshake extras are rejected outright in
// package mc.
//
// Backends that consume this: Paper 1.19+ (proxies.proxy-protocol),
// Velocity (advanced.haproxy-protocol), Geyser (bedrock enable-proxy-protocol).
//
// Layout, per the specification at
// https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt:
//
//	 0..11  signature
//	    12  version (high nibble, always 2) and command (low nibble)
//	    13  address family (high nibble) and transport (low nibble)
//	14..15  length of the address block, big endian
//	   16..  address block
package proxyproto

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Signature is the 12-byte constant every v2 header opens with. It contains a
// NUL at index 5, so it must never be handled as a C string.
var Signature = [12]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// Commands occupy the low nibble of byte 12.
const (
	cmdLocal = 0x0 // connection made by the proxy itself; address block ignored
	cmdProxy = 0x1 // connection relayed on behalf of the address block
	version2 = 0x2
)

// Address families occupy the high nibble of byte 13.
const (
	famUnspec = 0x0
	famInet   = 0x1
	famInet6  = 0x2
)

// Transport is the low nibble of byte 13. Minecraft's Java edition is STREAM;
// Bedrock's RakNet and the voice-chat plugins are DGRAM.
type Transport uint8

const (
	TransportUnspec Transport = 0x0
	TransportStream Transport = 0x1
	TransportDgram  Transport = 0x2
)

// Header sizes.
const (
	// HeaderLen is the fixed part: signature, two nibble-packed bytes, length.
	HeaderLen = 16
	// addrLen4 is a source and destination IPv4 address plus both ports.
	addrLen4 = 12
	// addrLen6 is a source and destination IPv6 address plus both ports.
	addrLen6 = 36
	// MaxLen bounds a header we are willing to read, including TLVs we skip.
	MaxLen = HeaderLen + 536
)

var (
	// ErrNoSignature means the bytes are not a PROXY v2 header at all.
	ErrNoSignature = errors.New("proxyproto: missing v2 signature")
	// ErrNeedMore means the buffer holds only part of a header.
	ErrNeedMore = errors.New("proxyproto: need more data")
	// ErrMalformed means the header is a v2 header but structurally invalid.
	ErrMalformed = errors.New("proxyproto: malformed header")
)

// Append writes a PROXY command header describing a connection that arrived
// from src and landed on dst, and returns the extended buffer.
//
// The specification requires both addresses to share an address family. Where
// they do not — a v6 client reaching a v4 backend, say — src wins, because the
// client address is the entire point of the header, and dst is replaced by the
// unspecified address of the client's family with its original port preserved.
func Append(buf []byte, src, dst netip.AddrPort, tp Transport) []byte {
	srcAddr, dstAddr := src.Addr().Unmap(), dst.Addr().Unmap()

	var fam byte
	var blockLen int
	switch {
	case srcAddr.Is4():
		fam, blockLen = famInet, addrLen4
		if !dstAddr.Is4() {
			dstAddr = netip.AddrFrom4([4]byte{})
		}
	case srcAddr.Is6():
		fam, blockLen = famInet6, addrLen6
		if !dstAddr.Is6() {
			dstAddr = netip.AddrFrom16([16]byte{})
		}
	default:
		// An invalid source address cannot be described. Emit a LOCAL header
		// so the backend still sees a well-formed stream and simply falls back
		// to the socket's own peer address.
		return AppendLocal(buf)
	}

	buf = append(buf, Signature[:]...)
	buf = append(buf, version2<<4|cmdProxy, fam<<4|byte(tp))
	buf = binary.BigEndian.AppendUint16(buf, uint16(blockLen))

	if fam == famInet {
		a4, d4 := srcAddr.As4(), dstAddr.As4()
		buf = append(buf, a4[:]...)
		buf = append(buf, d4[:]...)
	} else {
		a16, d16 := srcAddr.As16(), dstAddr.As16()
		buf = append(buf, a16[:]...)
		buf = append(buf, d16[:]...)
	}
	buf = binary.BigEndian.AppendUint16(buf, src.Port())
	return binary.BigEndian.AppendUint16(buf, dst.Port())
}

// AppendLocal writes a LOCAL header: a connection the proxy opened for its own
// purposes, such as a health check, carrying no address block.
func AppendLocal(buf []byte) []byte {
	buf = append(buf, Signature[:]...)
	buf = append(buf, version2<<4|cmdLocal, famUnspec<<4|byte(TransportUnspec))
	return binary.BigEndian.AppendUint16(buf, 0)
}

// Header is a decoded v2 header.
type Header struct {
	// Local reports a LOCAL command, whose address block carries no meaning.
	Local bool
	Src   netip.AddrPort
	Dst   netip.AddrPort
	Tp    Transport
	// Len is the total encoded size, so a reader can skip past the header to
	// the payload behind it.
	Len int
}

// Parse decodes a v2 header from the front of b.
//
// It exists for the integration tests' fake backends and for the
// "elixirguard check" probe, which verifies a real backend accepts what we
// emit. The proxy itself only ever writes headers.
func Parse(b []byte) (*Header, error) {
	if len(b) < len(Signature) {
		// Only claim "need more" while the bytes so far still match; a
		// mismatch is decidable immediately and must not stall a reader.
		if !matchesSignaturePrefix(b) {
			return nil, ErrNoSignature
		}
		return nil, ErrNeedMore
	}
	if string(b[:len(Signature)]) != string(Signature[:]) {
		return nil, ErrNoSignature
	}
	if len(b) < HeaderLen {
		return nil, ErrNeedMore
	}

	if b[12]>>4 != version2 {
		return nil, ErrMalformed
	}
	blockLen := int(binary.BigEndian.Uint16(b[14:16]))
	if blockLen > MaxLen-HeaderLen {
		return nil, ErrMalformed
	}
	if len(b) < HeaderLen+blockLen {
		return nil, ErrNeedMore
	}

	h := &Header{Len: HeaderLen + blockLen, Tp: Transport(b[13] & 0x0F)}

	switch b[12] & 0x0F {
	case cmdLocal:
		h.Local = true
		return h, nil
	case cmdProxy:
	default:
		return nil, ErrMalformed
	}

	block := b[HeaderLen : HeaderLen+blockLen]
	switch b[13] >> 4 {
	case famInet:
		if blockLen < addrLen4 {
			return nil, ErrMalformed
		}
		h.Src = netip.AddrPortFrom(
			netip.AddrFrom4([4]byte(block[0:4])), binary.BigEndian.Uint16(block[8:10]))
		h.Dst = netip.AddrPortFrom(
			netip.AddrFrom4([4]byte(block[4:8])), binary.BigEndian.Uint16(block[10:12]))
	case famInet6:
		if blockLen < addrLen6 {
			return nil, ErrMalformed
		}
		h.Src = netip.AddrPortFrom(
			netip.AddrFrom16([16]byte(block[0:16])), binary.BigEndian.Uint16(block[32:34]))
		h.Dst = netip.AddrPortFrom(
			netip.AddrFrom16([16]byte(block[16:32])), binary.BigEndian.Uint16(block[34:36]))
	case famUnspec:
		// A valid header carrying no usable address; treat it like LOCAL.
		h.Local = true
	default:
		return nil, ErrMalformed
	}
	return h, nil
}

// matchesSignaturePrefix reports whether b could still grow into a signature.
func matchesSignaturePrefix(b []byte) bool {
	for i := range b {
		if b[i] != Signature[i] {
			return false
		}
	}
	return true
}
