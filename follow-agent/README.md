# follow-agent

Forwards your Mac's SSH agent (such as 1Password) to the Rex sessions you are using on allowed remote servers. When you move to another Mac, that Mac's agent takes over.

This is a stopgap until Rex forwards client SSH agents itself (upstream feedback `1577374759510089881`, accepted).

## Behavior

Run it on every Mac you use. It watches the remote hosts saved in Rex (`Settings > Remote Hosts` or `rex hosts`), skips the local machine by comparing `server.status.host_id`, and follows every remote host allowed by this Mac's policy.

The Rex app claims the panes in view when you use them, so the Mac that claimed a pane last, and still owns one, is the one in use.

- That Mac runs `rex -S ENDPOINT forward ssh-agent` for the session. The others stop theirs.
- Adding or removing a remote host in the Rex app starts or stops following it right away.
- Before each reconnect and each new forward, it checks that the endpoint still leads to the same server and account.
- If a followed endpoint stops answering, it tries the host's other endpoints.
- It never starts a local Rex server. If none is running, it waits for one.
- Panes owned by CLI clients do not count.
- If no Mac owns a pane, or several do and the last one to claim has none left, nothing is forwarded and the session uses the server's own agent.

## Policy configuration

By default, `follow-agent` loads and merges two optional TOML files in `$XDG_CONFIG_HOME/rex` (or `~/.config/rex`), reloading automatically on edits or `SIGHUP`:

- `follow-agent.toml` for shared rules across Macs.
- `follow-agent.local.toml` for local overrides on one Mac (gitignored).

Pass `--config FILE` (repeatable) to override the default file list.

Each rule sets at least `endpoint` (glob on network hostname or Unix socket path) or `host_id` (`server.status.host_id`), plus an optional `account` (`server.whoami.account`). Fields within one rule combine with AND. Rules across `allow` and merged files combine with OR, and any matching `deny` rule wins.

A saved host name without a scheme or port can lead to `https` on 443, `https` on 7297 or `http` on 7297. An `allow` rule must match all of them, while a `deny` rule applies if it matches any. A `deny` rule that names an `account` also applies when the server does not report one.

Blank values are errors, and so are socket paths that start with `~/`: write the full path.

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
deny = [
  { endpoint = "unix:///tmp/linux-lab-*.sock" },
]
```

## Limits

- A forward covers a whole session, not one pane.
- While it is up, any process running as the server's account can use your agent. Only allow servers and accounts you trust.
- The identity check and the forward are separate connections, so an endpoint repointed in the moment between them is not caught until the next check.
- It does not reach shells that set `SSH_AUTH_SOCK` themselves.
- Macs are told apart by computer name. Names must differ, and a rename needs a restart.

## Choosing an agent per command

`SSH_AUTH_SOCK` decides which agent a process uses. Leave it alone to follow the Mac in use, or point it at the server's own agent, which suits unattended jobs.

To always use one Mac, keep this running there:

```sh
rex -S HOST forward new -s SESSION -R '~/.ssh/agents/my-mac.sock':"$SSH_AUTH_SOCK"
```

Then set `SSH_AUTH_SOCK=~/.ssh/agents/my-mac.sock` on the server. That socket stays open even when you are not using the Mac.

## Install

It must be a user LaunchAgent, not a LaunchDaemon, so that 1Password can show its prompts.

```sh
cd ~/.config/rex/follow-agent
go build -o follow-agent .
cp me.yuzuru.rexrc.follow-agent.plist ~/Library/LaunchAgents/
# In the copy, replace REPLACE_USER.
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/me.yuzuru.rexrc.follow-agent.plist
```

After a rebuild:

```sh
launchctl kickstart -k "gui/$(id -u)/me.yuzuru.rexrc.follow-agent"
```

After editing the plist, run `bootout` and then `bootstrap`. `kickstart` keeps the old arguments.

```sh
launchctl bootout "gui/$(id -u)/me.yuzuru.rexrc.follow-agent"
```

Logs go to `~/Library/Logs/rex-follow-agent.log`.
