package follow

import (
	"slices"

	"github.com/Nagato-Yuzuru/rexrc/follow-agent/internal/rex"
)

// usage tracks which device is using each session on a host. It starts from a
// snapshot and is kept current by events alone.
//
// It relies on the Rex app claiming the blocks in view as soon as someone uses them
// there, so the device that claimed a block last is the one in use.
type usage struct {
	apps     map[rex.ClientID]rex.Device // desktop apps only; nobody sits at other clients
	sessions map[rex.SessionID]*sessionUsage
}

type sessionUsage struct {
	owners     map[rex.BlockID]rex.ClientID // owned blocks only
	latest     rex.Device                   // the last device whose app became an owner
	eventGen   uint64
	liveLatest bool
	inspected  bool
}

func newUsage(clients []rex.ClientInfo) *usage {
	u := &usage{
		apps:     make(map[rex.ClientID]rex.Device),
		sessions: make(map[rex.SessionID]*sessionUsage),
	}
	for _, client := range clients {
		u.recordClient(client)
	}
	return u
}

// register records a session known to exist on the server before its layout is inspected,
// so a subsequent SessionDestroyed event can remove it and cancel pending inspection retries.
func (u *usage) register(id rex.SessionID) {
	u.session(id)
}

// load sets a session's block owners from a snapshot. A snapshot does not say who
// claimed a block last, so the focused block's owner seeds latest unless a live app
// ownership event has already established it.
func (u *usage) load(id rex.SessionID, view rex.SessionView) {
	session := u.session(id)
	clear(session.owners)
	for block := range view.Blocks() {
		if block.Owner != "" {
			session.owners[block.BlockID] = block.Owner
		}
	}
	if !session.liveLatest {
		if focused, ok := view.FocusedOwner(); ok {
			session.latest = u.apps[focused]
		}
	}
	session.inspected = true
}

func (u *usage) isInspected(id rex.SessionID) bool {
	session, ok := u.sessions[id]
	return ok && session.inspected
}

func (u *usage) eventGenOf(id rex.SessionID) (uint64, bool) {
	session, ok := u.sessions[id]
	if !ok || session.inspected {
		return 0, false
	}
	return session.eventGen, true
}

func (u *usage) deviceOf(client rex.ClientID) (rex.Device, bool) {
	device, ok := u.apps[client]
	return device, ok
}

func (u *usage) hasOtherApp(self rex.Device) bool {
	for _, device := range u.apps {
		if device != self {
			return true
		}
	}
	return false
}

// apply updates the state and returns the sessions whose user may have changed.
func (u *usage) apply(ev rex.Event) []rex.SessionID {
	switch e := ev.(type) {
	case rex.BlockOwnerChanged:
		session := u.session(e.SessionID)
		session.eventGen++
		if e.Owner == "" {
			delete(session.owners, e.BlockID)
			return []rex.SessionID{e.SessionID}
		}
		session.owners[e.BlockID] = e.Owner
		if device, isApp := u.apps[e.Owner]; isApp {
			session.latest = device
			session.liveLatest = true
		}
		return []rex.SessionID{e.SessionID}
	case rex.BlockClosed:
		session := u.session(e.SessionID)
		session.eventGen++
		delete(session.owners, e.BlockID)
		return []rex.SessionID{e.SessionID}
	case rex.SessionDestroyed:
		delete(u.sessions, e.SessionID)
		return []rex.SessionID{e.SessionID}
	case rex.ClientUpserted:
		if u.recordClient(e.Client) {
			return u.sessionsOwnedBy(e.Client.ClientID)
		}
	case rex.ClientLeft:
		delete(u.apps, e.ClientID)
		return u.sessionsOwnedBy(e.ClientID)
	case rex.HostsChanged, rex.IgnoredEvent:
	}
	return nil
}

// userOf returns the device that became an owner last, while it still owns a block.
// After that, it returns the only device left owning one, if there is exactly one.
func (u *usage) userOf(id rex.SessionID) (rex.Device, bool) {
	session, ok := u.sessions[id]
	if !ok {
		return "", false
	}
	var remaining []rex.Device
	for _, owner := range session.owners {
		device, isApp := u.apps[owner]
		if !isApp {
			continue
		}
		if device == session.latest {
			return device, true
		}
		if !slices.Contains(remaining, device) {
			remaining = append(remaining, device)
		}
	}
	if len(remaining) != 1 {
		return "", false
	}
	return remaining[0], true
}

func (u *usage) session(id rex.SessionID) *sessionUsage {
	session, ok := u.sessions[id]
	if !ok {
		session = &sessionUsage{owners: make(map[rex.BlockID]rex.ClientID)}
		u.sessions[id] = session
	}
	return session
}

// recordClient reports whether the client's app device changed.
func (u *usage) recordClient(client rex.ClientInfo) bool {
	previous := u.apps[client.ClientID]
	device, isApp := client.AppDevice()
	if isApp {
		u.apps[client.ClientID] = device
	} else {
		delete(u.apps, client.ClientID)
	}
	return device != previous
}

func (u *usage) sessionsOwnedBy(client rex.ClientID) []rex.SessionID {
	var ids []rex.SessionID
	for id, session := range u.sessions {
		for _, owner := range session.owners {
			if owner == client {
				ids = append(ids, id)
				break
			}
		}
	}
	return ids
}
