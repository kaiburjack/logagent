# Contributing to logagent

Thanks for helping! Bug reports, fixes, docs and features are all welcome. For anything larger
than a small fix, please open an issue first so we can agree on the approach. Security issues go
through private reporting, never a public issue: see [SECURITY.md](SECURITY.md).

Contributions are licensed under the [MIT License](LICENSE). No CLA and no DCO sign-off are
required.

## Development setup

logagent is Linux-only C (epoll, inotify, signalfd, Landlock, seccomp), built as C2y by the
compilers of the toolchain image, `deploy/dev/toolchain/Containerfile`: LLVM's clang, GCC for
its analyzer, and cppcheck, each from source at a pinned commit, plus the Alpine sysroots the
release binaries are cross-compiled against. CI runs every C job in that image, so a result
there is a result here. [docs/development.md](docs/development.md) says how to build it, and how
to develop on a machine that is not Linux: `scripts/devpod.sh` stands up a kind cluster on
Podman with a builder pod running that image and the checkout mounted into it.

For the rest you need:

- Go, at least the version in `tools/go.mod`: the CI tools (actionlint, gitleaks, helm,
  helm-unittest, helm-docs, kubeconform, kube-linter) are pinned there (kube-linter in
  `tools/kube-linter/go.mod`) and run with `scripts/tool <name>`: no install step, and the same
  versions as CI;
- the linters that are not Go tools, at the versions CI pins: shellcheck, hadolint and
  [zizmor](https://docs.zizmor.sh/) in `tools/images.Dockerfile`, and yamllint in
  `tools/python/requirements.txt` (`pip install --require-hashes -r` it into a venv);
- Docker or Podman for the images, and kind and kubectl for the chart's cluster test.

## Tests and linters

```sh
make test               # unit tests
make itest              # integration tests: the real binary against a synthetic pod tree
make ASAN=1 test itest  # the same under AddressSanitizer and UBSan
make TSAN=1 test itest  # and under ThreadSanitizer
make valgrind           # unit tests under memcheck
make analyze            # GCC's and clang's analyzers, clang-tidy, cppcheck: findings are errors
make fuzz               # every libFuzzer target for FUZZ_SECONDS (10) each
scripts/cbmc.sh         # the bounded proofs of tests/cbmc (CBMC, in a container)
make TLS=0 test         # the builds with a part left out: without TLS,
make test-noh2          # and without HTTP/2 (and so gRPC)
scripts/devpod.sh check # unit, integration, smoke, and the end-to-end checks against real servers

scripts/chart-lint.sh   # the Helm chart: lint, schemas, unit tests, docs, and every rendered
                        # configuration checked by the agent itself
scripts/chart-smoke.sh charts/logagent/ci/kind-values.yaml \
  --set image.repository=localhost/logagent --set image.tag=dev --set image.pullPolicy=Never
scripts/check-version-sync.sh
```

The unit suites, the integration cases and the fuzz targets run side by side, sized by the
processors there are to run on (`scripts/cpus.sh`, which counts a container's CPU limit too): a
unit suite to a processor, each in a process of its own, eight integration cases to a processor,
at most 48, and a fuzz target to a processor. `LOGAGENT_TEST_JOBS`, `LOGAGENT_ITEST_JOBS` and
`FUZZ_JOBS` set the numbers instead; `LOGAGENT_TEST_JOBS=1` runs every unit suite in one process,
one after another, which is what a debugger wants.

A failed integration case prints the end of its agent's log, and `LOGAGENT_ITEST_KEEP=1` keeps
its directory as well -- configuration, positions, output -- and names it. A case has sixteen ports
of its own and fails if it asks for a seventeenth; an agent or control plane whose port answers
from some other process fails its start, so a stray process cannot pass another case's checks.
A second runner beside the first -- a filtered run while the whole suite is going -- takes ports
of its own, from 13000 up, and a third refuses to start. What a case starts dies with it, and
the case with the runner. A stub fails the case that sets
something its mode never reads. `tools/perf/coverage.sh` says which lines the suites run.

The unit tests run on a clock that stands still (`src/mono.h`): a pass of the event loop that
finds nothing to do moves it on by the wait instead of sleeping, so a backoff or a batch timeout
takes a test no time, and what it measures in time is what the code decided. A test that needs the
kernel's clock calls `mono_real()`, and `mono_fake()` when it is done. A loop that finds something
to do on every pass never moves that clock on, so each suite has five minutes before SIGALRM ends
it rather than hanging the run.

CI runs all of these on every pull request that touches what they cover, and the nightly
workflow runs each fuzz target for minutes and the integration tests under the sanitizers
several times over. Our sources build warning-free under the Makefile's `WARNINGS`
(`-Wconversion` and more besides) and analyse clean: fix findings, and silence a genuine false
positive at its site with the tool's bare directive, never by disabling a check.

The code has no comments. Names, small functions and tests say what the code does; the reasons
for a design go in `docs/`, and the reasons for a change in its commit message. The exceptions
are tool directives (`NOLINT`, `shellcheck`, `hadolint`, `zizmor`, `x-release-please-version`,
the version after a pinned action's digest, the `// cbmc:` and `// expect:` lines that
`tests/cbmc/run.sh` reads) and the chart's `# --` value descriptions, which helm-docs turns
into its README.

Rules for changes:

- A bug fix comes with a test that fails without it.
- A new behaviour is documented where users look for it: `docs/config.md` for configuration,
  metrics and their labels, `docs/design.md` for how it works, the chart's `values.yaml`
  comments (and its README, from `README.md.gotmpl`) for the chart.
- The agent holds itself to fixed memory ceilings and runs on every node: say what a change
  costs in CPU and memory, and measure it (`tools/perf/`, see its README).
- The agent sandboxes itself after startup (docs/config.md, "Sandbox"). Anything that opens a
  file or makes a system call at run time that it did not before needs a policy rule, and a test
  that runs with the sandbox on.
- A fuzz find is a corpus entry that reproduces it: commit it to
  `tests/fuzz/regressions/<target>/` with the fix, and every `make fuzz-regress` replays it.

### The Helm chart

New values need a schema entry (`values.schema.json`), a helm-unittest case in
`charts/logagent/tests/` and a regenerated README (`scripts/tool helm-docs --chart-search-root
charts/logagent`). Two guarantees are checked and must stay true: a pod rolls only when what it
runs changes (an upgrade to a new chart version alone changes no pod template), and no selector
carries a version label. `chart-smoke.sh` only runs when the current kube context is a kind
cluster (`kind-*`), or against a context you name with `--kube-context`; it refuses a namespace
that already exists and only deletes what it created.

## Commit messages and pull requests

We squash-merge, and the **PR title becomes the commit message**.
[release-please](https://github.com/googleapis/release-please) derives versions and the
changelog from those messages, so PR titles must follow
[Conventional Commits](https://www.conventionalcommits.org/):

```
<type>[(scope)][!]: <description>

feat(sink): gzip for the OTLP sink        → minor release (pre-1.0: minor)
fix(tailer): keep the offset on a rename  → patch release
feat!: drop the v1 route syntax           → breaking (pre-1.0: minor)
docs: explain the GKE setup               → no release
```

Types: `feat`, `fix`, `perf`, `revert`, `deps` (released) and `docs`, `refactor`, `test`,
`build`, `ci`, `chore`, `style` (not released). The `pr-title` check enforces the format.

## Dependencies

Dependabot proposes updates weekly (with a cooldown): actions (also in `.github/actions/`),
the glibc image's base, the CI tools in `tools/go.mod`, the images and tool versions in
`tools/images.Dockerfile`, yamllint in `tools/python/` and the chart's `helm test` image. Groups
bundle minor and patch updates, and security fixes in groups of their own (one PR per entry of
`.github/dependabot.yml`, not one per dependency); a major gets a PR of its own. Patch and minor updates, and
digest-only refreshes of an image, are approved by the "Dependabot auto-merge" workflow
([docs/repository-setup.md](docs/repository-setup.md), section 3a); majors need a review.

What Dependabot can't bump:

- the toolchain image: its compilers follow their branch heads, and moving a pin, or the base
  image's digest, rebuilds LLVM and GCC from source; see "The toolchain image" in
  [docs/development.md](docs/development.md);
- the vendored libraries in `third_party/` (`scripts/vendor-mbedtls.sh` for Mbed TLS);
- the kubeconform schema commits and `KUBE_VERSIONS` in `scripts/chart-lint.sh`: bump them when
  a Kubernetes minor is released.

New dependencies need a good reason: the agent runs on every node, and every dependency is
attack surface and memory.

## Releases

Maintainers merge the release PR that release-please keeps up to date; the Release workflow
then tags, builds, signs and publishes the binaries, the images and the chart. See
[docs/repository-setup.md](docs/repository-setup.md).
