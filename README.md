# logagent

[![CI](https://github.com/kaiburjack/logagent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kaiburjack/logagent/actions/workflows/ci.yml)
[![Lint](https://github.com/kaiburjack/logagent/actions/workflows/lint.yml/badge.svg?branch=main)](https://github.com/kaiburjack/logagent/actions/workflows/lint.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/kaiburjack/logagent/badge)](https://scorecard.dev/viewer/?uri=github.com/kaiburjack/logagent)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Kubernetes log agent in C. One static binary runs as a DaemonSet, tails
the container logs the kubelet writes, and ships them to Loki, Elasticsearch, Google Cloud
Logging or an OpenTelemetry collector.

```sh
helm install logagent oci://ghcr.io/kaiburjack/charts/logagent --version X.Y.Z \
  --namespace logagent --create-namespace -f values.yaml
```

The chart's [README](charts/logagent/README.md) says what to put in `values.yaml`. The image is
`ghcr.io/kaiburjack/logagent` (`FROM scratch`, amd64 and arm64), and every release carries the
static binaries; images, chart and binaries are signed, with build provenance
([verifying them](docs/repository-setup.md#8-verifying-releases)).

```sh
make                                   # build/logagent (Linux only)
build/logagent -c /etc/logagent/config.yaml
```

- [docs/config.md](docs/config.md): configuration
- [Runtime log formats and tested configurations](docs/runtime-formats.md)
- [Parser functions for matching, joining and extracting fields](docs/parser-api.md)
- [docs/metrics.md](docs/metrics.md): every metric, with its type and labels
- [docs/design.md](docs/design.md): how it works
- [docs/development.md](docs/development.md): building, testing, the dev cluster
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md)

## Security

- **The image** holds the binary and its licences, nothing else: no shell, no shared libraries, no
  package manager. It runs as an unprivileged user by default. The agent pods run as root to read
  `/var/log/pods` (owned by root, mode 0640). The chart drops every capability, makes the root
  filesystem read-only, turns off privilege escalation and applies the runtime's default seccomp
  profile.
- **The agent sandboxes itself** once started, with Landlock and seccomp. From then on it reaches
  only the files its configuration needs, and cannot start programs or new processes. See
  [Sandbox](docs/config.md#sandbox).
- **The binary** is statically linked and position independent. Its stack is not executable, no
  memory segment is both writable and executable, and what the start-up code relocates becomes
  read-only. Every image build checks this with `scripts/hardening-check.sh` and refuses a binary
  that lacks any of it.
- **Off:** the compiler's stack protector and, on arm64, signed return addresses, by choice:
  measured, they cost 1–4 % more instructions per line. Checked libc calls (`_FORTIFY_SOURCE`) and
  control-flow enforcement (CET on x86-64, BTI on arm64) are not available with the musl libc the
  binary links.
- **Releases:** images, chart and binaries are signed with Sigstore and carry build provenance. The
  images also carry an SBOM.
- **Checks:** the unit and integration suites run under AddressSanitizer, UndefinedBehaviorSanitizer
  and ThreadSanitizer, and the unit suite under Valgrind. The parsers run under a fuzzer, and CBMC
  proves a few functions for every input up to a size. GCC's analyzer, the Clang static analyzer,
  clang-tidy and cppcheck read the C sources. CI also runs CodeQL, Semgrep, gitleaks, zizmor, Trivy,
  Grype and OpenSSF Scorecard.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

MIT licensed.
