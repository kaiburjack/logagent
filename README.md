# logagent

[![CI](https://github.com/kaiburjack/logagent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kaiburjack/logagent/actions/workflows/ci.yml)
[![Lint](https://github.com/kaiburjack/logagent/actions/workflows/lint.yml/badge.svg?branch=main)](https://github.com/kaiburjack/logagent/actions/workflows/lint.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/kaiburjack/logagent/badge)](https://scorecard.dev/viewer/?uri=github.com/kaiburjack/logagent)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Kubernetes log agent in C: one static binary of about 1.1 MB that runs as a DaemonSet, tails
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
- [docs/metrics.md](docs/metrics.md): every metric, with its type and labels
- [docs/design.md](docs/design.md): how it works
- [docs/development.md](docs/development.md): building, testing, the dev cluster
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md)

MIT licensed.
