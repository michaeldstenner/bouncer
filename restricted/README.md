# Stock bouncer in a restricted macOS account

For an account whose user must not change, switch off or get round
bouncer: a child's, say. The parent installs; the account only runs it.

    restricted/install <account> <instructions.md> <policy.md> <facts.env> \
      [root] [home] [group] [uid]

Run by the parent, no sudo. It copies bouncer to /Users/Shared/bouncer
(root), readable and not writable by the account, and the hook runs it
with `<root>/<account>` as HOME, so config, policy and log are the
parent's. Defaults: home /Users/<account>, group fam-<account>, uid from
`id -u`. Run it again after any change.

The instructions (the account's CLAUDE.md) and the policy are templates.
Each `KEY=value` line of the facts file fills `@KEY@`; install itself
fills `@HOME@` and `@TMP@` (his Claude Code temp folder). An unfilled
`@KEY@` stops the install. A made-up example:

    # facts.env
    NAME=Robin
    BORN="May 2014"

    # policy.md
    This is @NAME@'s own assistant (born @BORN@). It works in ~/polly.
    Here ~ is @HOME@. It may read its own task output in @TMP@.

Four settings were added for it (`project`, `on_abort`, `on_bad_input`,
`input_chars`; see docs/restricted-account.md). All are off unless set.

The session must be launched with, and only these work:

    --settings /Users/Shared/bouncer/<account>/settings.json
    --setting-sources ""  --permission-mode dontAsk

A second `--settings` replaces the first, so the launcher merges its own
hooks into ours. With `--setting-sources ""` the account's CLAUDE.md is
not read; pass --append-system-prompt-file <root>/<account>/CLAUDE.md.

The account is the fence; bouncer is a guide. Code the agent is allowed
to run can read its key, start another claude, or kill the hook (then
Claude refuses what needs permission, but runs its own read-only
commands unlogged).

Tests: `python3 -m unittest test_restricted_account` (about 40 s).

Policy cases for the real judge, against an installed folder (often a
scratch one), the key in ANTHROPIC_API_KEY:

    restricted/eval <account> <installed folder> <cases.json> [runs]
