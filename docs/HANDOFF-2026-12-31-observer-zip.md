# Offsite observer ZIP handoff, 2026-12-31

The `feat/observer-handoff-20261231` branch builds on the independent
observer's `20eb51f` deployment implementation. GitLab remains primary.
The GitHub mirror publishes reviewable source. A private ZIP combines a
reviewed revision with two approved public names. It contains no bot, chat,
ping secret, home inventory or monitoring state.

The operator can [verify it independently](HOSTING.md#verify-the-zip),
then run [one guest command](../START-HERE.md). Installation, public checks,
provider tests and activation each need explicit consent. Reuse the existing
credentials through protected files or hidden prompts. The public-only
profile never enables private networking. Keep `SOURCE.txt`, the trusted
digest and field evidence in the private operator record.

The [validation record](VALIDATION.md) separates local evidence from field
tests. Public source publication does not install a guest, send the ZIP,
prove recipient delivery or change a parent repository's pinned revision.

## Remaining operator work

1. Recheck the reviewed commit and the two authorized names with the owner.
   Confirm the schedule and independent email integration, then provision
   the dedicated unprivileged systemd LXC with nesting off and the hosting
   operator's approval. Keep monitoring disabled if the temporary sandbox
   check with a non-secret credential fails. Never relax confinement or
   switch guest type to bypass it.
2. Complete the live prompts together. Confirm Telegram incident and recovery
   IDs, a missed heartbeat and recovery, and an explicit failure and recovery.
   Require a healthy scheduled result and share only its reduced status line.
3. Confirm restart and reboot, a stopped-observer notification, provider-path
   failure and recovery with isolated test credentials, encrypted backup and
   a network-disconnected restore. Preserve state on failure.
4. Review the [remaining gates](REVIEW.md) before any broader coverage.
   Follow [Operations](OPERATIONS.md) to stop or retire the installation.
