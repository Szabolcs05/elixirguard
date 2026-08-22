package mc

import "strconv"

// javaVersions maps a Java Edition protocol number to the release (or range of
// releases) that speak it, sourced from the Minecraft Wiki's protocol-version
// table at https://minecraft.wiki/w/Module:Protocol_version/Versions.
//
// Several releases share a protocol number, so the label is the range rather
// than a single version — a client reporting 767 genuinely could be either
// 1.21 or 1.21.1, and claiming otherwise in the panel would be a guess.
//
// Adding a new Minecraft release means adding one line here. An absent number
// degrades to "Unknown (proto N)", so a stale table costs a label, never a
// connection.
var javaVersions = map[int32]string{
	4:   "1.7.2-1.7.5",
	5:   "1.7.6-1.7.10",
	47:  "1.8.x",
	107: "1.9",
	108: "1.9.1",
	109: "1.9.2",
	110: "1.9.3-1.9.4",
	210: "1.10.x",
	315: "1.11",
	316: "1.11.1-1.11.2",
	335: "1.12",
	338: "1.12.1",
	340: "1.12.2",
	393: "1.13",
	401: "1.13.1",
	404: "1.13.2",
	477: "1.14",
	480: "1.14.1",
	485: "1.14.2",
	490: "1.14.3",
	498: "1.14.4",
	573: "1.15",
	575: "1.15.1",
	578: "1.15.2",
	735: "1.16",
	736: "1.16.1",
	751: "1.16.2",
	753: "1.16.3",
	754: "1.16.4-1.16.5",
	755: "1.17",
	756: "1.17.1",
	757: "1.18-1.18.1",
	758: "1.18.2",
	759: "1.19",
	760: "1.19.1-1.19.2",
	761: "1.19.3",
	762: "1.19.4",
	763: "1.20-1.20.1",
	764: "1.20.2",
	765: "1.20.3-1.20.4",
	766: "1.20.5-1.20.6",
	767: "1.21-1.21.1",
	768: "1.21.2-1.21.3",
	769: "1.21.4",
	770: "1.21.5",
	771: "1.21.6",
	772: "1.21.7-1.21.8",
	773: "1.21.9-1.21.10",
	774: "1.21.11",

	// From here the names switch to calendar versioning: two-digit year, then
	// the drop number within that year. 1.21.11 was the last 1.x release.
	//
	// The protocol counter did not restart with the rename — 775 follows 774 —
	// because the wire format did not change, only the naming did. There is no
	// bare "26": the first drop of the year is 26.1.
	775: "26.1.x",
	776: "26.2",
}

// snapshotBit marks a protocol number as belonging to a snapshot rather than a
// release. Snapshot numbers count upward from this bit independently of the
// release series, so they cannot be resolved to a name.
const snapshotBit int32 = 0x40000000

// JavaVersion names the Minecraft release that speaks the given protocol
// number. Unrecognised numbers render as "Unknown (proto N)" rather than being
// dropped, so an unfamiliar client still shows up in the panel instead of
// silently vanishing from the histogram.
func JavaVersion(protocol int32) string {
	// The sign check matters: every bit is set in a negative number, so a bare
	// mask would report the -1 ping sentinel as a snapshot.
	if protocol > 0 && protocol&snapshotBit != 0 {
		return "Snapshot " + strconv.Itoa(int(protocol&^snapshotBit))
	}
	if v, ok := javaVersions[protocol]; ok {
		return v
	}
	return "Unknown (proto " + strconv.Itoa(int(protocol)) + ")"
}

// KnownJavaVersion reports whether the protocol number resolves to a named
// release. The panel uses this to separate real version traffic from the long
// tail of scanners that send arbitrary numbers.
func KnownJavaVersion(protocol int32) bool {
	_, ok := javaVersions[protocol]
	return ok
}
