package rex

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"iter"
)

// ErrInvalidEvent indicates a malformed JSON line from `rex events --json`.
var ErrInvalidEvent = errors.New("invalid rex event JSON")

// Host is a Rex server label or endpoint passed to `rex -S`.
type Host string

// HostID identifies a Rex server's persistent machine and account state (`server.status.host_id`).
type HostID string

// SessionID identifies a session on a Rex server.
type SessionID string

// BlockID identifies a block (pane) on a Rex server.
type BlockID string

// ClientID identifies an attached client connection on a Rex server.
type ClientID string

// Device is the human-readable label of a Rex desktop app client (computer name).
type Device string

// ClientInfo describes a connected client returned by `client.list` or client events.
type ClientInfo struct {
	ClientID ClientID   `json:"client_id"`
	Info     ClientMeta `json:"info"`
}

// ClientMeta holds client metadata reported to the server.
type ClientMeta struct {
	Kind  string `json:"kind"`
	Label Device `json:"label"`
}

// AppDevice returns the client's device label when the client is a desktop app.
// CLI clients own blocks they create, and nobody sits at them.
func (c ClientInfo) AppDevice() (Device, bool) {
	if c.Info.Kind != "app" || c.Info.Label == "" {
		return "", false
	}
	return c.Info.Label, true
}

// Session is an entry from `session.list`.
type Session struct {
	SessionID SessionID `json:"session_id"`
	Label     string    `json:"label"`
}

// ServerStatus holds identity and listener metadata returned by `server.status`.
type ServerStatus struct {
	HostID    HostID           `json:"host_id"`
	Tailscale *TailscaleStatus `json:"tailscale"`
	Listeners []ListenerStatus `json:"listeners"`
}

// TailscaleStatus holds built-in Tailscale listener metadata from `server.status`.
type TailscaleStatus struct {
	DNSName string `json:"dns_name"`
}

// ListenerStatus describes one listener entry from `server.status`.
type ListenerStatus struct {
	Endpoint  string   `json:"endpoint"`
	Addresses []string `json:"addresses"`
}

// HostList is the output of `rex hosts list --json`.
type HostList struct {
	Home  HomeStatus        `json:"home"`
	Hosts []ListedHostEntry `json:"hosts"`
}

// HomeStatus describes the user's Rex home server from `rex hosts list --json`.
type HomeStatus struct {
	Endpoint    string `json:"endpoint"`
	ThisMachine bool   `json:"this_machine"`
	Reached     bool   `json:"reached"`
}

// ListedHostEntry wraps a saved host in `rex hosts list --json`.
type ListedHostEntry struct {
	Host SavedHost `json:"host"`
}

// SavedHost describes one configured host in `rex hosts list --json`.
type SavedHost struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	Endpoints []string `json:"endpoints"`
	HostID    HostID   `json:"host_id"`
}

// SessionView is the layout snapshot returned by `session.view`.
type SessionView struct {
	SessionID      SessionID `json:"session_id"`
	ActiveWindowID string    `json:"active_window_id"`
	Windows        []Window  `json:"windows"`
}

// Window is one tab inside a SessionView.
type Window struct {
	WindowID       string  `json:"window_id"`
	FocusedBlockID BlockID `json:"focused_block_id"`
	Layers         []Layer `json:"layers"`
}

// Layer is a tiled or floating pane group inside a Window.
type Layer struct {
	Blocks []Block `json:"blocks"`
}

// Block is a pane entry inside a Layer.
type Block struct {
	BlockID BlockID  `json:"block_id"`
	Owner   ClientID `json:"owner"`
}

// Blocks yields every block placed in one of the session's windows.
func (v SessionView) Blocks() iter.Seq[Block] {
	return func(yield func(Block) bool) {
		for _, w := range v.Windows {
			for _, layer := range w.Layers {
				for _, block := range layer.Blocks {
					if !yield(block) {
						return
					}
				}
			}
		}
	}
}

// FocusedOwner returns the client owning the active window's focused block.
func (v SessionView) FocusedOwner() (ClientID, bool) {
	for _, w := range v.Windows {
		if w.WindowID != v.ActiveWindowID {
			continue
		}
		for _, layer := range w.Layers {
			for _, block := range layer.Blocks {
				if block.BlockID == w.FocusedBlockID {
					return block.Owner, block.Owner != ""
				}
			}
		}
	}
	return "", false
}

// Event is a decoded notification from `rex events --all --json`.
//
//sumtype:decl
type Event interface {
	isEvent()
}

// BlockOwnerChanged fires when a block gains, transfers, or loses its owning client.
// Owner is empty when the block is left without one.
type BlockOwnerChanged struct {
	SessionID SessionID `json:"-"`
	BlockID   BlockID   `json:"block_id"`
	Owner     ClientID  `json:"owner"`
}

func (BlockOwnerChanged) isEvent() {}

// BlockClosed fires when a block closes or its window moves to another session.
// No BlockOwnerChanged accompanies it.
type BlockClosed struct {
	SessionID SessionID `json:"-"`
	BlockID   BlockID   `json:"block_id"`
}

func (BlockClosed) isEvent() {}

// ClientUpserted fires on `client_joined` and `client_changed`.
type ClientUpserted struct {
	Client ClientInfo `json:"client"`
}

func (ClientUpserted) isEvent() {}

// ClientLeft fires when a client disconnects from the server.
type ClientLeft struct {
	ClientID ClientID `json:"client_id"`
}

func (ClientLeft) isEvent() {}

// SessionDestroyed fires when a session is destroyed on the server.
type SessionDestroyed struct {
	SessionID SessionID `json:"session_id"`
}

func (SessionDestroyed) isEvent() {}

// HostsChanged fires when the server's saved host list changes.
type HostsChanged struct{}

func (HostsChanged) isEvent() {}

// IgnoredEvent represents any valid Rex event outside follow-agent's domain.
type IgnoredEvent struct {
	Type string
}

func (IgnoredEvent) isEvent() {}

type wireEnvelope struct {
	Type    string         `json:"type"`
	Payload jsontext.Value `json:"payload"`
}

type wireSessionEvent struct {
	SessionID SessionID    `json:"session_id"`
	Event     wireEnvelope `json:"event"`
}

// ParseEvent decodes one JSON line emitted by `rex events --all --json`.
// It returns ErrInvalidEvent when line is not valid Rex event JSON.
func ParseEvent(line []byte) (Event, error) {
	var outer wireEnvelope
	if err := json.Unmarshal(line, &outer); err != nil {
		return nil, fmt.Errorf("decoding event envelope: %w: %v", ErrInvalidEvent, err)
	}
	if outer.Type == "" {
		return nil, fmt.Errorf("missing event type: %w", ErrInvalidEvent)
	}

	switch outer.Type {
	case "session_event":
		return parseSessionEvent(outer.Payload)
	case "client_joined", "client_changed":
		var ev ClientUpserted
		if err := json.Unmarshal(outer.Payload, &ev); err != nil {
			return nil, fmt.Errorf("decoding %s: %w: %v", outer.Type, ErrInvalidEvent, err)
		}
		return ev, nil
	case "client_left":
		var ev ClientLeft
		if err := json.Unmarshal(outer.Payload, &ev); err != nil {
			return nil, fmt.Errorf("decoding client_left: %w: %v", ErrInvalidEvent, err)
		}
		return ev, nil
	case "session_destroyed":
		var ev SessionDestroyed
		if err := json.Unmarshal(outer.Payload, &ev); err != nil {
			return nil, fmt.Errorf("decoding session_destroyed: %w: %v", ErrInvalidEvent, err)
		}
		return ev, nil
	case "hosts_changed":
		return HostsChanged{}, nil
	default:
		return IgnoredEvent{Type: outer.Type}, nil
	}
}

func parseSessionEvent(payload jsontext.Value) (Event, error) {
	var se wireSessionEvent
	if err := json.Unmarshal(payload, &se); err != nil {
		return nil, fmt.Errorf("decoding session_event payload: %w: %v", ErrInvalidEvent, err)
	}
	switch se.Event.Type {
	case "block_owner_changed":
		var ev BlockOwnerChanged
		if len(se.Event.Payload) > 0 {
			if err := json.Unmarshal(se.Event.Payload, &ev); err != nil {
				return nil, fmt.Errorf("decoding block_owner_changed: %w: %v", ErrInvalidEvent, err)
			}
		}
		ev.SessionID = se.SessionID
		return ev, nil
	case "block_closed":
		var ev BlockClosed
		if err := json.Unmarshal(se.Event.Payload, &ev); err != nil {
			return nil, fmt.Errorf("decoding block_closed: %w: %v", ErrInvalidEvent, err)
		}
		ev.SessionID = se.SessionID
		return ev, nil
	default:
		return IgnoredEvent{Type: se.Event.Type}, nil
	}
}
