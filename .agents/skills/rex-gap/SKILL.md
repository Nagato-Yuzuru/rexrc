---
name: rex-gap
description: Record and retire rex gaps as GitHub issues in this repo. Use when Rex turns out to lack a capability we wanted (a CLI command or flag, Lua API, event, setting, or working behaviour) and the work is deferred or detours around it; and when reviewing a Rex changelog or upgrading Rex, to check which gaps it closed.
---

# Rex gaps

A **rex gap** is a capability we wanted from Rex and could not get, so the work was deferred or detours around it. Issues labelled `rex-gap` are the memory for them: this config and Rex both change fast, and the need is forgotten long before Rex catches up.

Every issue is written for a **cold handoff**. Its reader is an agent months later, on a newer Rex, with none of today's context: not this conversation, not the code as it stands now. That agent must be able to understand the need, re-check the gap, and finish the work from the issue alone.

## Filing

First confirm the gap against the installed Rex: `rex version`, `--help`, the rex skill, the Rex docs and changelog. A gap fixed only in a newer release is still a gap; name the release.

1. Look for an existing issue: `gh issue list --label rex-gap --state all --search "<keywords>"`. If one covers it, add the new evidence as a comment instead.
2. Search Rex's feedback forum for an upstream report.
3. Draft the issue in English from `.github/ISSUE_TEMPLATE/rex-gap.md`, filling every section. Make each section stand alone: commands with their output, versions, permalinks pinned to a commit SHA, and a "Done when" check that runs as written. Show the user the draft and file it only after they say yes: `gh issue create --label rex-gap --title "rex gap: …" --body-file <draft>`.
4. Mark each workaround site `-- HACK(#N): <one line>`.

## Retiring

When reviewing a Rex changelog or upgrading Rex, run the "Done when" check of each open `rex-gap` issue against the new version, and report which gaps it closes. Close a gap from the commit that removes its workaround (`Closes #N`).
