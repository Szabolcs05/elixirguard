package proxy

import (
	"strings"
	"testing"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/mc"
)

func TestOfflineJavaStatusLabelsTheVersion(t *testing.T) {
	// An empty version name renders as a blank entry in the server list, which
	// reads like a broken server rather than a maintenance message.
	off := config.OfflineConfig{MOTD: "Down", MaxPlayers: 50}

	fresh := offlineJavaStatus(off, 763, nil)
	if fresh.VersionName() != "Offline" {
		t.Errorf("version name = %q with nothing cached, want a placeholder", fresh.VersionName())
	}
	if online, max, _ := fresh.Players(); online != 0 || max != 50 {
		t.Errorf("players = %d/%d, want 0/50", online, max)
	}
	if !strings.Contains(string(fresh.JSON()), "Down") {
		t.Errorf("status = %s, want the offline MOTD", fresh.JSON())
	}

	// With a cached response, the backend's own name is kept so the entry
	// still looks like the same server.
	cached := mc.NewStatus("Live", "Paper 1.20.1", 763, 7, 200)
	withCache := offlineJavaStatus(off, 763, cached)
	if withCache.VersionName() != "Paper 1.20.1" {
		t.Errorf("version name = %q, want the backend's last-known name", withCache.VersionName())
	}

	// An explicit override wins over both.
	off.VersionName = "Maintenance"
	if got := offlineJavaStatus(off, 763, cached).VersionName(); got != "Maintenance" {
		t.Errorf("version name = %q, want the configured override", got)
	}
}

func TestOfflineJavaStatusEchoesClientProtocol(t *testing.T) {
	// Echoing the client's own protocol keeps the entry joinable, so the
	// player reads the maintenance message instead of a version-mismatch cross.
	for _, protocol := range []int32{47, 763, 774} {
		s := offlineJavaStatus(config.OfflineConfig{MOTD: "Down"}, protocol, nil)
		if !strings.Contains(string(s.JSON()), `"protocol":`+itoa(protocol)) {
			t.Errorf("protocol %d was not echoed: %s", protocol, s.JSON())
		}
	}
}

func itoa(v int32) string {
	if v == 0 {
		return "0"
	}
	var digits []byte
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	return string(digits)
}
