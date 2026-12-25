# follow-agent

Forwards your Mac's SSH agent (such as 1Password) to the Rex sessions you use on allowed remote servers. When you switch Macs, the new Mac's agent takes over.

This is a stopgap until Rex forwards client SSH agents itself (upstream feedback `1577374759510089881`, accepted).

## Behavior

Run it on every Mac you use. It watches your saved Rex hosts, skips the local machine by `server.status.host_id`, and follows every remote host allowed by policy.

The Rex app claims panes when you focus them. The Mac that claimed a pane last, and still owns one, runs `rex -S ENDPOINT forward ssh-agent` for that session while other Macs stop theirs.

- Panes owned by CLI clients do not count.
- When no Mac qualifies, nothing is forwarded and the session falls back to the server's own agent.

## Policy

`follow-agent` merges `follow-agent.toml` and `follow-agent.local.toml` (gitignored) from `$XDG_CONFIG_HOME/rex` or `~/.config/rex`, and reloads on file edits or `SIGHUP`. Pass `--config FILE` (repeatable) to override those paths.

Every `allow` rule requires `endpoint` (a network hostname/IP pattern or full Unix socket path glob), with optional `host_id` (`server.status.host_id`) and `account` (`server.whoami.account`) to narrow it. `deny` rules set `endpoint`, `host_id`, or both, plus an optional `account`. Fields in a rule combine with AND. `allow` rules combine with OR, and any matching `deny` rule wins. Network patterns support `*` globs in the hostname and path (ports must be literal numbers). For bare hostnames without scheme or port, `allow` must match every origin Rex tries (`https:443`, `https:7297`, `http:7297`) with an exact trailing dot on the hostname, while `deny` matches if any origin matches and ignores one trailing dot.

```toml
#:schema ./follow-agent/schema.json

[[allow]]
endpoint = "*.example-tailnet.ts.net"
account = "alice"

[[allow]]
endpoint = "unix:///tmp/linux-lab-*.sock"
host_id = "0e9d6c1f-4a3b-4a52-9c85-2f6d3f6f2f10"
account = "alice"

[devices."Work-MBP"]
deny = [{ endpoint = "unix:///tmp/linux-lab-*.sock" }]
```

## Limits

- A forward covers a whole session, not one pane, and any process running under the remote account can use your agent while it is up.
- Shells that set `SSH_AUTH_SOCK` themselves do not see the forwarded agent.
- Macs are identified by `ComputerName`, which must be unique. Renaming a Mac requires a restart.
- If a saved endpoint moves from this Mac to another machine without a host list change, `follow-agent` does not probe it again until the host list changes or the local Rex server or `follow-agent` restarts.
- After pointing a policy symlink (or a symlinked directory on its path) somewhere else, send `SIGHUP`; until then, the old rules stay in force, including for a new `deny` rule.

## Per-command override

Leave `SSH_AUTH_SOCK` alone to follow the active Mac, or point it at the server's own agent for unattended jobs. To pin a command to one specific Mac, keep a dedicated forward running on that Mac and point `SSH_AUTH_SOCK` at `~/.ssh/agents/my-mac.sock` on the server.

```sh
rex -S HOST forward new -s SESSION -R '~/.ssh/agents/my-mac.sock':"$SSH_AUTH_SOCK"
```

## Install

Run it as a user LaunchAgent (not a LaunchDaemon) so 1Password can show prompts.

```sh
cd ~/.config/rex/follow-agent
go build -o follow-agent .
cp me.yuzuru.rexrc.follow-agent.plist ~/Library/LaunchAgents/
# Replace REPLACE_USER in ~/Library/LaunchAgents/me.yuzuru.rexrc.follow-agent.plist.
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/me.yuzuru.rexrc.follow-agent.plist
```

Restart after rebuilding the binary:

```sh
launchctl kickstart -k "gui/$(id -u)/me.yuzuru.rexrc.follow-agent"
```

Reload after editing the plist (`kickstart` keeps old arguments):

```sh
launchctl bootout "gui/$(id -u)/me.yuzuru.rexrc.follow-agent"
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/me.yuzuru.rexrc.follow-agent.plist
```

Logs go to `~/Library/Logs/rex-follow-agent.log`.
