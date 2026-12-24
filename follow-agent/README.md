# follow-agent

Forwards your Mac's SSH agent (such as 1Password) to the Rex sessions you are using on remote servers. When you move to another Mac, that Mac's agent takes over.

This is a stopgap until Rex forwards client SSH agents itself (upstream feedback `1577374759510089881`, accepted).

## Behavior

Run it on every Mac you use. The Rex app claims the panes in view when you use them, so the Mac that claimed a pane last, and still owns one, is the one in use.

- That Mac runs `rex forward ssh-agent` for the session. The others stop theirs.
- Panes owned by CLI clients do not count.
- If no Mac owns a pane, or several do and the last one to claim has none left, nothing is forwarded and the session uses the server's own agent.

## Limits

- A forward covers a whole session, not one pane.
- While it is up, any process running as the server's account can use your agent. Only pass `--host` for servers you trust.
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
# In the copy, replace REPLACE_USER and REPLACE_HOST. Repeat --host for more servers.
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
