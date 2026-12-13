---
name: rex-gap
description: Record and retire rex gaps as GitHub issues in this repo. Use when Rex lacks a capability we wanted or misbehaves, so work is deferred or needs a workaround; and when reviewing a Rex changelog or upgrading Rex, to check which gaps it closed.
---

# Rex gaps

A **rex gap** is a capability we wanted from Rex and could not get, or a Rex behaviour that is broken, so the work was deferred or needs a workaround. Issues labelled `rex-gap` are the memory for them: this config and Rex both change fast, and the need is forgotten long before Rex catches up.

Every issue is written for a **cold handoff**. Its reader is an agent months later, on a newer Rex, with none of today's context: not this conversation, not the code as it stands now. That agent must be able to understand the need, re-check the gap, and finish the work from the issue alone.

## Filing

Propose each gap before the task ends, whatever the task was about. First confirm it against the installed Rex: `rex version`, `--help`, the rex skill, the Rex docs and changelog. A gap fixed only in a newer release is still a gap; name the release.

1. Look for an existing issue: `gh issue list --label rex-gap --state all --search "<keywords>"`. If one covers it, add the new evidence as a comment instead.
2. Search Rex's feedback forum for an upstream report.
3. Draft the issue in English from `.github/ISSUE_TEMPLATE/rex-gap.md`, filling every section. Then reread it as the cold reader: from the issue alone, can they rerun "Done when" and know what to change? Show the user the draft; file it after they say yes: `gh issue create --label rex-gap --title "rex gap: …" --body-file <draft>`.
4. Mark each workaround site `-- HACK(#N): <one line>`.

## Retiring

When reviewing a Rex changelog or upgrading Rex, run the "Done when" check of each open `rex-gap` issue against the new version, and report which gaps it closes. Close a gap from the commit that removes its workaround (`Closes #N`).
