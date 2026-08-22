package stats

import (
	"cmp"
	"slices"
)

// sortByLoginsDesc orders versions by real player traffic first.
//
// Logins are the primary key and pings only the tiebreak, because the ping
// histogram is dominated by internet-wide scanners: sorting on pings would put
// whatever protocol number the scanners happen to use at the top of the panel,
// above the versions people actually play on.
func sortByLoginsDesc(v []VersionCount) {
	slices.SortFunc(v, func(a, b VersionCount) int {
		if n := cmp.Compare(b.Logins, a.Logins); n != 0 {
			return n
		}
		if n := cmp.Compare(b.Pings, a.Pings); n != 0 {
			return n
		}
		// Edition then protocol last, so equal counts render in a stable order
		// instead of shuffling on every refresh.
		if n := cmp.Compare(a.Edition, b.Edition); n != 0 {
			return n
		}
		return cmp.Compare(a.Protocol, b.Protocol)
	})
}

// sortByCountDesc orders labels by count, breaking ties by name so the panel
// does not reshuffle equal rows between refreshes.
func sortByCountDesc(v []NameCount) {
	slices.SortFunc(v, func(a, b NameCount) int {
		if n := cmp.Compare(b.Count, a.Count); n != 0 {
			return n
		}
		return cmp.Compare(a.Name, b.Name)
	})
}
