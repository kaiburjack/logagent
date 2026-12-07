<!--
The PR title becomes the squash commit message and feeds release-please, so it
must be a Conventional Commit, e.g. "feat(sink): gzip for the OTLP sink" or
"fix!: refuse a route without sinks" (the pr-title check enforces this).
Security issues: do not open a PR; report privately (see SECURITY.md).
-->

## What and why

## How it was tested

- [ ] `make test`, `make itest` (Linux; elsewhere `scripts/devpod.sh run make test`, docs/development.md)
- [ ] `make analyze`, warning-free under the Makefile's `WARNINGS`
- [ ] A new behaviour or a fix comes with a test that fails without it
- [ ] Chart changes: `scripts/chart-lint.sh` (and `scripts/chart-smoke.sh` against a kind cluster)
- [ ] `docs/config.md`, `docs/design.md` and the chart's values documentation updated where behaviour changed

## Notes for reviewers

<!-- Breaking changes (configuration keys, metrics, labels), performance numbers, follow-ups. -->
