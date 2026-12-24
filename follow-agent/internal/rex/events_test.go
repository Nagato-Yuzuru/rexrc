package rex_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

func TestParseEvent(t *testing.T) {
	t.Parallel()

	hugeText := strings.Repeat("x", 100*1024)

	tests := []struct {
		name    string
		line    string
		want    rex.Event
		wantErr error
	}{
		{
			name: "session block_owner_changed take",
			line: `{"type":"session_event","payload":{"session_id":"session:s1","event":{"type":"block_owner_changed","payload":{"block_id":"block:b1","owner":"client:c1","previous":"client:c0","reason":"take"}}}}`,
			want: rex.BlockOwnerChanged{
				SessionID: "session:s1",
				BlockID:   "block:b1",
				Owner:     "client:c1",
			},
		},
		{
			name: "session block_owner_changed disconnect without owner",
			line: `{"type":"session_event","payload":{"session_id":"session:s1","event":{"type":"block_owner_changed","payload":{"block_id":"block:b1","previous":"client:c1","reason":"disconnect"}}}}`,
			want: rex.BlockOwnerChanged{
				SessionID: "session:s1",
				BlockID:   "block:b1",
			},
		},
		{
			name: "session block_closed",
			line: `{"type":"session_event","payload":{"session_id":"session:s1","event":{"type":"block_closed","payload":{"block_id":"block:b1","reason":"exit"}}}}`,
			want: rex.BlockClosed{SessionID: "session:s1", BlockID: "block:b1"},
		},
		{
			name: "client_joined decodes to ClientUpserted",
			line: `{"type":"client_joined","payload":{"client":{"client_id":"client:c1","info":{"kind":"app","label":"MacBook"}}}}`,
			want: rex.ClientUpserted{
				Client: rex.ClientInfo{
					ClientID: "client:c1",
					Info:     rex.ClientMeta{Kind: "app", Label: "MacBook"},
				},
			},
		},
		{
			name: "client_changed decodes to ClientUpserted",
			line: `{"type":"client_changed","payload":{"client":{"client_id":"client:c2","info":{"kind":"cli","label":""}}}}`,
			want: rex.ClientUpserted{
				Client: rex.ClientInfo{
					ClientID: "client:c2",
					Info:     rex.ClientMeta{Kind: "cli"},
				},
			},
		},
		{
			name: "client_left",
			line: `{"type":"client_left","payload":{"client_id":"client:c1"}}`,
			want: rex.ClientLeft{ClientID: "client:c1"},
		},
		{
			name: "session_destroyed",
			line: `{"type":"session_destroyed","payload":{"session_id":"session:s9"}}`,
			want: rex.SessionDestroyed{SessionID: "session:s9"},
		},
		{
			name: "oversized unrelated block event becomes IgnoredEvent",
			line: `{"type":"session_event","payload":{"session_id":"session:s1","event":{"type":"block_event","payload":{"text":"` + hugeText + `"}}}}`,
			want: rex.IgnoredEvent{Type: "block_event"},
		},
		{
			name: "unknown top-level event becomes IgnoredEvent",
			line: `{"type":"server_heartbeat","payload":{"ts":1}}`,
			want: rex.IgnoredEvent{Type: "server_heartbeat"},
		},
		{
			name:    "malformed json fails with ErrInvalidEvent",
			line:    `{"type":`,
			wantErr: rex.ErrInvalidEvent,
		},
		{
			name:    "missing type fails with ErrInvalidEvent",
			line:    `{"payload":{}}`,
			wantErr: rex.ErrInvalidEvent,
		},
		{
			name:    "malformed block_owner_changed payload fails with ErrInvalidEvent",
			line:    `{"type":"session_event","payload":{"session_id":"session:s1","event":{"type":"block_owner_changed","payload":"bad"}}}`,
			wantErr: rex.ErrInvalidEvent,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := rex.ParseEvent([]byte(tc.line))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ParseEvent error = %v, want errors.Is(_, %v)", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseEvent unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("ParseEvent = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestClientAppDevice(t *testing.T) {
	t.Parallel()

	app := rex.ClientInfo{ClientID: "c1", Info: rex.ClientMeta{Kind: "app", Label: "Studio"}}
	if dev, ok := app.AppDevice(); !ok || dev != "Studio" {
		t.Fatalf("app.AppDevice() = (%q, %v), want (\"Studio\", true)", dev, ok)
	}

	cli := rex.ClientInfo{ClientID: "c2", Info: rex.ClientMeta{Kind: "cli", Label: "Studio"}}
	if dev, ok := cli.AppDevice(); ok || dev != "" {
		t.Fatalf("cli.AppDevice() = (%q, %v), want (\"\", false)", dev, ok)
	}

	unlabeled := rex.ClientInfo{ClientID: "c3", Info: rex.ClientMeta{Kind: "app"}}
	if dev, ok := unlabeled.AppDevice(); ok || dev != "" {
		t.Fatalf("unlabeled.AppDevice() = (%q, %v), want (\"\", false)", dev, ok)
	}
}

func TestSessionViewFocusedOwner(t *testing.T) {
	t.Parallel()

	view := rex.SessionView{
		SessionID:      "session:1",
		ActiveWindowID: "win:2",
		Windows: []rex.Window{
			{
				WindowID:       "win:1",
				FocusedBlockID: "blk:1",
				Layers:         []rex.Layer{{Blocks: []rex.Block{{BlockID: "blk:1", Owner: "client:wrong"}}}},
			},
			{
				WindowID:       "win:2",
				FocusedBlockID: "blk:3",
				Layers: []rex.Layer{
					{Blocks: []rex.Block{{BlockID: "blk:2", Owner: "client:other"}}},
					{Blocks: []rex.Block{{BlockID: "blk:3", Owner: "client:active"}}},
				},
			},
		},
	}

	if got, ok := view.FocusedOwner(); !ok || got != "client:active" {
		t.Fatalf("FocusedOwner() = (%q, %v), want (\"client:active\", true)", got, ok)
	}

	unowned := rex.SessionView{
		ActiveWindowID: "win:1",
		Windows: []rex.Window{{
			WindowID:       "win:1",
			FocusedBlockID: "blk:1",
			Layers:         []rex.Layer{{Blocks: []rex.Block{{BlockID: "blk:1"}}}},
		}},
	}
	if got, ok := unowned.FocusedOwner(); ok || got != "" {
		t.Fatalf("unowned FocusedOwner() = (%q, %v), want (\"\", false)", got, ok)
	}
}
