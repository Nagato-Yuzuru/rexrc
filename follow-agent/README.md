# follow-agent

Forwards your Mac's SSH agent (such as 1Password) to the Rex sessions you use on the remote servers you list. When you switch Macs, the new Mac's agent takes over.

This is a stopgap until Rex forwards client SSH agents itself (upstream feedback `1577374759510089881`, accepted).

## Behavior

Run it on every Mac you use. It follows every remote server listed in its config, and retries the ones it cannot reach. It recognizes this Mac by `server.status.host_id` and skips it, so your Macs can share one file.

The Rex app claims panes when you focus them. The Mac that claimed a pane last, and still owns one, runs `rex -S ENDPOINT forward ssh-agent` for that session while other Macs stop theirs.

- Panes owned by CLI clients do not count.
- When no Mac qualifies, nothing is forwarded and the session falls back to the server's own agent.

## Config

List the servers in `follow-agent.toml` in `$XDG_CONFIG_HOME/rex` or `~/.config/rex`. A server that is not listed never gets your agent.

```toml
#:schema ./follow-agent/schema.json

hosts = [
  "unix:///tmp/linux-lab-rex.sock",
  "ssh://build",
  "box.example-tailnet.ts.net",
]
```

- To add hosts on one Mac only, list them the same way in `follow-agent.local.toml` (gitignored). It cannot remove hosts from the shared file.
- A name without a scheme or port is tried as `https:443`, `https:7297`, then `http:7297`. `ssh://` without a port uses the port from your `ssh_config`.
- If several addresses lead to one server, the first to answer is used. Another one takes over when it stops working.
- Globs are not supported.

`follow-agent` reloads on file edits or `SIGHUP`. If `follow-agent.toml` is missing or either file is invalid, it does not start, or keeps the current hosts if it is already running. To stop all forwards, set `hosts = []`.

Pass `--config FILE` (repeatable) to use other files instead. All of them must exist.

## Limits

- A forward covers a whole session, not one pane, and any process running under the remote account can use your agent while it is up.
- Shells that set `SSH_AUTH_SOCK` themselves do not see the forwarded agent.
- Macs are identified by `ComputerName`, which must be unique. Renaming a Mac requires a restart.
- Any server that answers at a listed address gets your agent. The config does not pin its `host_id`.
- An address that led to this Mac, or to a server already followed through another address, is not probed again until the list changes, that other address fails, or `follow-agent` restarts.
- Another address takes over only when the event stream of the one in use breaks. While that stream stays up, forwards that fail are retried through the same address.
- After the config directory is recreated, or a config symlink (or a symlinked directory on its path) is pointed somewhere else, file edits may go unnoticed. Send `SIGHUP` after each edit, or restart `follow-agent`. Until then, the old hosts stay in use, including any that the new file removes.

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
