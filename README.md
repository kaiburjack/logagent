# logagent

A Kubernetes log agent in C: one static binary of about 1.4 MB that runs as a DaemonSet, tails
the container logs the kubelet writes, and ships them to Loki, Elasticsearch, Google Cloud
Logging or an OpenTelemetry collector.

```sh
make                                   # build/logagent (Linux only)
build/logagent -c /etc/logagent/config.yaml
```

- [docs/config.md](docs/config.md): configuration
- [docs/design.md](docs/design.md): how it works
- [docs/development.md](docs/development.md): building, testing, the dev cluster

MIT licensed.
