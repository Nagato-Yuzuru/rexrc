---
name: rex-gap
description: Record and retire rex gaps as GitHub issues in this repo. Use when Rex turns out to lack a capability we wanted (a CLI command or flag, Lua API, event, setting, or working behaviour) and the work is deferred or detours around it; and when reviewing a Rex changelog or upgrading Rex, to check which gaps it closed.
---

# Rex gaps

This config is small and changes fast, and so does Rex's API, so needs we hit and detours we took get forgotten. This repo's issues, labelled `rex-gap`, are the memory for them.

A **rex gap** is a capability we wanted from Rex and could not get. It takes one of two shapes:

- **deferred**: the user asked for it, or a feature needed it, and there was no way to do it, so the work stopped or shrank.
- **workaround**: we got it anyway through a detour (raw `rex.call`, polling, a shell helper, …).

A gap is **established** once checked against the installed Rex: `rex version`, `rex <cmd> --help`, the rex skill, and the Rex docs and changelog. A gap fixed only in a newer preview is still a gap; record the version that fixes it.

## Filing

Propose each established gap before the task ends, whatever the task was about. Issues and comments are written in English.

1. Search for an existing issue: `gh issue list --label rex-gap --state all --search "<keywords>"`. If one covers the gap, the proposal is a comment on it with the new evidence (another use case, a newer version still lacking it).
2. Search Rex's feedback forum for an upstream report, to link in the body.
3. Show the user the draft title and body, and ask whether to file it. Filing waits for their yes.
4. `gh issue create --label rex-gap`, titled with the missing piece in Rex's own terms, e.g. `rex gap: no Lua event when a block's program exits`, with the body below. Tell the user its number.
5. For a workaround, mark the code site `-- HACK(#N): <one line>`, so `grep 'HACK(#'` lists every detour still in place.

### Body

The reader is an agent on a **cold handoff**: no access to this conversation, months later, on a newer Rex. Write every section to stand alone, with concrete commands, paths and versions.

```markdown
## Need

The user-visible behaviour wanted, and which feature (file) wanted it.

## Gap

The exact missing piece. What was tried and the evidence it is absent:
commands run, their output, docs searched. `rex version` output.

## Current state

Workaround: what it does, where (permalink pinned to a commit SHA), and
its cost: what breaks it, what it cannot handle.
Or: none, feature deferred.

## Wanted API

A sketch of the call, flag or event that would close the gap.

## Done when

A command or snippet that shows Rex now supports it, and the change to
make here: the HACK(#N) to remove, or the feature to build.

## Upstream

Feedback link, or "not reported".
```

## Retiring

When reviewing a Rex changelog or upgrading Rex, list the open `rex-gap` issues and run each one's "Done when" check against the new version. Report which gaps the new version closes. Close a gap from the commit that removes its workaround or builds its feature (`Closes #N`).
