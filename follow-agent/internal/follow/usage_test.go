package follow

import (
	"fmt"
	"testing"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

func appClient(id rex.ClientID, device rex.Device) rex.ClientInfo {
	return rex.ClientInfo{ClientID: id, Info: rex.ClientMeta{Kind: "app", Label: device}}
}

func testClients() []rex.ClientInfo {
	return []rex.ClientInfo{
		appClient("laptop", "Laptop"),
		appClient("studio", "Studio"),
		{ClientID: "cli", Info: rex.ClientMeta{Kind: "cli", Label: "Laptop"}},
	}
}

func owned(block rex.BlockID, owner rex.ClientID) rex.Event {
	return rex.BlockOwnerChanged{SessionID: "s1", BlockID: block, Owner: owner}
}

func closed(block rex.BlockID) rex.Event {
	return rex.BlockClosed{SessionID: "s1", BlockID: block}
}

func reconcileTracked(u *usage, active map[rex.SessionID]rex.Device, ids []rex.SessionID) {
	for _, id := range ids {
		if dev, ok := u.userOf(id); ok {
			active[id] = dev
		} else {
			delete(active, id)
		}
	}
}

// wantUser fails unless device is using s1. An empty device means nobody is.
func wantUser(t *testing.T, u *usage, device rex.Device) {
	t.Helper()
	if got, ok := u.userOf("s1"); got != device || ok != (device != "") {
		t.Fatalf("userOf = (%q, %v), want %q", got, ok, device)
	}
}

// wantTrackedUser verifies both u.userOf("s1") and the session state maintained
// solely from the SessionIDs returned by u.apply.
func wantTrackedUser(t *testing.T, u *usage, active map[rex.SessionID]rex.Device, device rex.Device) {
	t.Helper()
	wantUser(t, u, device)
	if got, ok := active["s1"]; got != device || ok != (device != "") {
		t.Fatalf("tracked active[s1] = (%q, %v), want %q (u.apply missed returning s1)", got, ok, device)
	}
}

func TestUsageFollowsEvents(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		events []rex.Event
		want   rex.Device
	}{
		{"unknown session has no user", nil, ""},
		{"app that claims a block is the user", []rex.Event{owned("b1", "laptop")}, "Laptop"},
		{"CLI is never the user", []rex.Event{owned("b1", "cli")}, ""},
		{"latest claim wins while both own blocks", []rex.Event{owned("b1", "laptop"), owned("b2", "studio")}, "Studio"},
		{"claim passes back", []rex.Event{owned("b1", "laptop"), owned("b2", "studio"), owned("b1", "laptop")}, "Laptop"},
		{"CLI popup leaves the user in place", []rex.Event{owned("b1", "laptop"), owned("b2", "cli")}, "Laptop"},
		{"giving up one of two blocks keeps the user", []rex.Event{owned("b1", "laptop"), owned("b2", "laptop"), owned("b2", "")}, "Laptop"},
		{"giving up the last block ends use", []rex.Event{owned("b1", "laptop"), owned("b1", "")}, ""},
		{"losing the last block to a CLI ends use", []rex.Event{owned("b1", "laptop"), owned("b1", "cli")}, ""},
		{"closing the last block ends use", []rex.Event{owned("b1", "laptop"), closed("b1")}, ""},
		{"the only device left takes over", []rex.Event{owned("b1", "laptop"), owned("b2", "studio"), closed("b2")}, "Laptop"},
		{
			"two devices left are ambiguous",
			[]rex.Event{
				rex.ClientUpserted{Client: appClient("mini", "Mini")},
				owned("b1", "laptop"), owned("b2", "studio"), owned("b3", "mini"), closed("b3"),
			},
			"",
		},
		{
			"another client of the same device still counts",
			[]rex.Event{
				rex.ClientUpserted{Client: appClient("laptop2", "Laptop")},
				owned("b1", "laptop"), owned("b2", "studio"), owned("b3", "laptop2"), closed("b3"),
			},
			"Laptop",
		},
		{"client that left is not the user", []rex.Event{owned("b1", "laptop"), rex.ClientLeft{ClientID: "laptop"}}, ""},
		{
			"unlabeled app is not the user",
			[]rex.Event{
				rex.ClientUpserted{Client: appClient("new", "")},
				owned("b1", "new"),
			},
			"",
		},
		{
			"app named after it claimed a block counts",
			[]rex.Event{
				rex.ClientUpserted{Client: appClient("new", "")},
				owned("b1", "new"),
				rex.ClientUpserted{Client: appClient("new", "Laptop")},
			},
			"Laptop",
		},
		{
			"app renamed to another device transfers use",
			[]rex.Event{owned("b1", "laptop"), rex.ClientUpserted{Client: appClient("laptop", "Studio")}},
			"Studio",
		},
		{
			"app downgraded to CLI ends use",
			[]rex.Event{
				owned("b1", "laptop"),
				rex.ClientUpserted{Client: rex.ClientInfo{ClientID: "laptop", Info: rex.ClientMeta{Kind: "cli", Label: "Laptop"}}},
			},
			"",
		},
		{
			"CLI upsert leaves active user untouched",
			[]rex.Event{
				owned("b1", "laptop"),
				rex.ClientUpserted{Client: rex.ClientInfo{ClientID: "probe", Info: rex.ClientMeta{Kind: "cli", Label: "probe-1"}}},
			},
			"Laptop",
		},
		{"destroyed session has no user", []rex.Event{owned("b1", "laptop"), rex.SessionDestroyed{SessionID: "s1"}}, ""},
		{
			"other sessions do not interfere",
			[]rex.Event{owned("b1", "laptop"), rex.BlockOwnerChanged{SessionID: "s2", BlockID: "b9", Owner: "studio"}},
			"Laptop",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u := newUsage(testClients())
			active := make(map[rex.SessionID]rex.Device)
			for _, ev := range tc.events {
				reconcileTracked(u, active, u.apply(ev))
			}
			wantTrackedUser(t, u, active, tc.want)
		})
	}
}

func TestUsageStartsFromSnapshot(t *testing.T) {
	t.Parallel()

	// The first block is the focused one.
	view := func(owners ...rex.ClientID) rex.SessionView {
		blocks := make([]rex.Block, 0, len(owners))
		for i, owner := range owners {
			blocks = append(blocks, rex.Block{BlockID: rex.BlockID(fmt.Sprintf("b%d", i+1)), Owner: owner})
		}
		return rex.SessionView{
			ActiveWindowID: "w1",
			Windows:        []rex.Window{{WindowID: "w1", FocusedBlockID: "b1", Layers: []rex.Layer{{Blocks: blocks}}}},
		}
	}
	tests := []struct {
		name string
		view rex.SessionView
		want rex.Device
	}{
		{"empty session", rex.SessionView{}, ""},
		{"focused block decides between devices", view("laptop", "studio"), "Laptop"},
		{"CLI focus falls back to the only device", view("cli", "laptop"), "Laptop"},
		{"CLI focus between two devices is ambiguous", view("cli", "laptop", "studio"), ""},
		{"unowned blocks", view("", ""), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u := newUsage(testClients())
			u.load("s1", tc.view)
			wantUser(t, u, tc.want)
		})
	}
}

// Recorded from Rex 1.0.1 with two Macs sharing a session, IDs shortened: one splits
// the window, the other clicks a pane, then the first clicks its own pane again.
func TestUsageFollowsRecordedDeviceSwitch(t *testing.T) {
	t.Parallel()

	steps := []struct {
		events []string
		want   rex.Device
	}{
		{[]string{
			`{"type":"block_owner_changed","payload":{"block_id":"block:right","owner":"laptop","reason":"create"}}`,
			`{"type":"session_view_changed","payload":{"revision":3000000052}}`,
		}, "Laptop"},
		{[]string{
			`{"type":"block_owner_changed","payload":{"block_id":"block:left","owner":"studio","previous":"laptop","reason":"take"}}`,
			`{"type":"block_owner_changed","payload":{"block_id":"block:right","owner":"studio","previous":"laptop","reason":"take"}}`,
			`{"type":"session_view_changed","payload":{"revision":3000000053}}`,
			`{"type":"session_view_changed","payload":{"revision":3000000054}}`,
		}, "Studio"},
		{[]string{
			`{"type":"block_owner_changed","payload":{"block_id":"block:left","owner":"laptop","previous":"studio","reason":"take"}}`,
			`{"type":"block_owner_changed","payload":{"block_id":"block:right","owner":"laptop","previous":"studio","reason":"take"}}`,
			`{"type":"session_view_changed","payload":{"revision":3000000055}}`,
		}, "Laptop"},
	}

	u := newUsage(testClients())
	active := make(map[rex.SessionID]rex.Device)
	reconcileTracked(u, active, u.apply(owned("block:left", "laptop")))
	for _, step := range steps {
		for _, event := range step.events {
			ev, err := rex.ParseEvent([]byte(`{"type":"session_event","payload":{"session_id":"s1","event":` + event + `}}`))
			if err != nil {
				t.Fatalf("ParseEvent(%s): %v", event, err)
			}
			reconcileTracked(u, active, u.apply(ev))
		}
		wantTrackedUser(t, u, active, step.want)
	}
}

func TestUsageDeferredLoadPreservesLiveLatestAndTracksEventGen(t *testing.T) {
	t.Parallel()

	u := newUsage(testClients())
	u.register("s1")
	if u.isInspected("s1") {
		t.Fatal("registered session marked inspected before load")
	}
	if gen, ok := u.eventGenOf("s1"); !ok || gen != 0 {
		t.Fatalf("initial eventGenOf = (%d, %v), want (0, true)", gen, ok)
	}

	// Laptop claims b2 live while initial ViewSession is still pending.
	u.apply(owned("b2", "laptop"))
	if gen, ok := u.eventGenOf("s1"); !ok || gen != 1 {
		t.Fatalf("eventGenOf after BlockOwnerChanged = (%d, %v), want (1, true)", gen, ok)
	}
	u.apply(closed("b-temp"))
	if gen, ok := u.eventGenOf("s1"); !ok || gen != 2 {
		t.Fatalf("eventGenOf after BlockClosed = (%d, %v), want (2, true)", gen, ok)
	}

	// Snapshot reports Studio owning the focused block b1 and Laptop owning b2.
	// Because Laptop claimed b2 live, Laptop stays the active user while b1 is still recorded.
	u.load("s1", rex.SessionView{
		SessionID:      "s1",
		ActiveWindowID: "w1",
		Windows: []rex.Window{{
			WindowID:       "w1",
			FocusedBlockID: "b1",
			Layers: []rex.Layer{{Blocks: []rex.Block{
				{BlockID: "b1", Owner: "studio"},
				{BlockID: "b2", Owner: "laptop"},
			}}},
		}},
	})
	if !u.isInspected("s1") {
		t.Fatal("expected session inspected after load")
	}
	if _, needInspect := u.eventGenOf("s1"); needInspect {
		t.Fatal("expected eventGenOf to report needInspect=false once inspected")
	}
	wantUser(t, u, "Laptop")

	// Closing Laptop's block b2 falls back to Studio, proving load populated b1 from the snapshot.
	u.apply(closed("b2"))
	wantUser(t, u, "Studio")

	// Registering s2 and destroying it before load removes it from pending inspection.
	u.register("s2")
	u.apply(rex.SessionDestroyed{SessionID: "s2"})
	if _, needInspect := u.eventGenOf("s2"); needInspect {
		t.Fatal("destroyed session still reported needInspect=true")
	}
}
