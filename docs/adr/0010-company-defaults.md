# ADR 0010: Company defaults from MDM

- **Status:** decided 2026-12-20.

## Context

A company that gives Taillight to its people wants it set up before they open it, above all the bypass list: `local` and
`17.0.0.0/8`. People may change it afterwards. The company uses an MDM, such as Mosyle.

## Decision

A configuration profile sets one key, `Defaults`, in the preferences of `com.brianmacy.taillight`. Its value is a YAML or JSON
document, or a dictionary, with the same names as the settings file, and holds only what the company wants to set:

```json
{ "bypass": ["local", "17.0.0.0/8"], "exit_nodes": ["auto"] }
```

There are three layers. Each sets only some settings, and the upper one wins:

1. what the user changed (`settings.yaml`)
2. the company's defaults
3. Taillight's own ([config/defaults.yaml](../../config/defaults.yaml))

- **Nothing is locked.** They are defaults, not rules.
- **The settings file holds only what the user changed** (`version: 2`), so new company defaults reach everyone who did not change
  that setting. In a file from an earlier version, which held every setting, a value equal to Taillight's default counts as not
  changed by the user.
- **Going back to the company's value** undoes the user's change: who turns the exit node off and on again follows the company as
  before.
- **The bypass list** of the company replaces Taillight's. What the user adds and removes is kept as `bypass_add` and
  `bypass_remove`, over whatever list lies below. The company can use these two names as well, to change Taillight's list instead
  of replacing it.
- **A document with a mistake is not used at all**, for the reason in [ADR 0003](0003-bypass-list.md). Taillight goes on without it;
  the system log and `taillight defaults` say why.
- The menu bar app reads the key at its start and every minute. The tunnel gets the finished settings, as before.

## Limits

- Everyone who can read the Mac's preferences can read the document. It must not hold secrets.
- Any program of the user's can also write this key (`defaults write`). That gives it no more than the settings file does.

## Not chosen

- **Rules that people can't change:** not asked for. A second key could hold them later.
- **A file in `/Library/Application Support`:** an MDM needs a script or a package for that; a profile is what MDMs are made for, and
  removing it takes the defaults away again.
