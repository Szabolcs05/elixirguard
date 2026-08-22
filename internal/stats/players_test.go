package stats

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// TestVoiceSessionsAreNotPlayers guards a double-count.
//
// A voice-chat relay is a second transport belonging to someone who is already
// counted as a player on the route they are playing on. Counting the voice
// session as well showed every player with voice chat twice in the panel.
func TestVoiceSessionsAreNotPlayers(t *testing.T) {
	c := NewCollector(50)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)

	addr := netip.MustParseAddr("81.182.132.12")

	// One person: a Java login, plus the voice-chat session that belongs to it.
	c.Submit(Event{Kind: KindLogin, Edition: EditionJava, Protocol: 776,
		Version: "26.2", Name: "ItsSzaby", Client: addr, Session: 1, Route: "java"})
	c.Submit(Event{Kind: KindLogin, Edition: EditionOther, Client: addr,
		Session: 2, Route: "voicechat", Proto: "udp"})
	drain(t, c)

	online := c.Online()
	if len(online) != 1 {
		t.Fatalf("%d players online, want 1: %+v", len(online), online)
	}
	if online[0].Name != "ItsSzaby" || online[0].Route != "java" {
		t.Errorf("online player = %+v, want the Java session", online[0])
	}

	// The voice session must still be visible as relay activity.
	var sawSession bool
	for _, r := range c.Recent(10) {
		if r.Route == "voicechat" && r.Result == "session" {
			sawSession = true
		}
	}
	if !sawSession {
		t.Error("the voice session was not recorded in the connection log at all")
	}

	// And it must not pollute the player-shaped statistics.
	if ed := c.Editions(); ed[EditionOther] != 0 {
		t.Errorf("editions = %v, want no %q among player editions", ed, EditionOther)
	}
	if v := c.Versions(func(int32) string { return "x" }); len(v) != 1 {
		t.Errorf("versions = %+v, want only the Java client", v)
	}
}

func TestBedrockSessionsArePlayers(t *testing.T) {
	// Bedrock is the other way round: a RakNet session is a distinct person,
	// not a side-channel, so it must be counted.
	c := NewCollector(50)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)

	c.Submit(Event{Kind: KindLogin, Edition: EditionJava, Protocol: 776,
		Name: "JavaPlayer", Client: netip.MustParseAddr("203.0.113.1"), Session: 1})
	c.Submit(Event{Kind: KindLogin, Edition: EditionBedrock, Protocol: 11,
		Version: "RakNet v11", Client: netip.MustParseAddr("203.0.113.2"), Session: 2})
	drain(t, c)

	if online := c.Online(); len(online) != 2 {
		t.Errorf("%d players online, want 2 (one Java, one Bedrock): %+v", len(online), online)
	}
}

func TestVoiceSessionEndIsHarmless(t *testing.T) {
	// The end event for a session that was never in the online map must not
	// disturb the player who happens to share the address.
	c := NewCollector(50)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)

	addr := netip.MustParseAddr("81.182.132.12")
	c.Submit(Event{Kind: KindLogin, Edition: EditionJava, Name: "ItsSzaby",
		Protocol: 776, Client: addr, Session: 1})
	c.Submit(Event{Kind: KindLogin, Edition: EditionOther, Client: addr, Session: 2})
	drain(t, c)

	c.Submit(Event{Kind: KindSessionEnd, Edition: EditionOther, Client: addr,
		Session: 2, Duration: time.Second})
	drain(t, c)

	if online := c.Online(); len(online) != 1 || online[0].Name != "ItsSzaby" {
		t.Errorf("online = %+v, want the Java player still listed", online)
	}
}
