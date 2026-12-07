# Security policy

logagent runs on every node of a cluster, reads every container's log and holds credentials for
the places it ships them to, so we take vulnerability reports seriously and are grateful for
them.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion.** Report privately through
GitHub's private vulnerability reporting:

<https://github.com/kaiburjack/logagent/security/advisories/new>
(repository → *Security* → *Report a vulnerability*)

Please include the affected version (`logagent -V`, the image digest or the chart version), the
configuration that matters (with credentials removed), a description of the impact and steps or
a proof of concept to reproduce it. Never include real credentials, tokens or log lines with
personal data.

What to expect:

- an acknowledgement within a few working days;
- an assessment and, for confirmed issues, a fix plan; we keep you updated in the advisory;
- coordinated disclosure: we publish a GitHub security advisory (with a CVE where appropriate)
  together with the fixed release, and credit you unless you prefer not to be named.

## Supported versions

logagent is pre-1.0. Security fixes go into the **latest release** only; please upgrade to it
before reporting. The `edge` image tracks `main` and is not a supported release.

| Version | Supported |
|---|---|
| latest release | yes |
| older releases | no |
| `edge` / `main` | best effort |

## Scope

In scope:

- the agent and the control plane (`src/`), including its parsers of log lines, its clients of
  the sinks' protocols, the subscription between agents and control plane, and its sandbox
  (docs/config.md, "Sandbox");
- the vendored libraries as logagent builds and uses them (`third_party/`);
- the container image `ghcr.io/kaiburjack/logagent`, the Helm chart
  `oci://ghcr.io/kaiburjack/charts/logagent` and the release artifacts (archives, checksums,
  signatures, SBOMs, provenance);
- the chart's defaults, where a default makes a deployment insecure;
- this repository's GitHub Actions workflows (supply-chain issues).

Out of scope:

- issues that need a compromised node, kubelet or apiserver, or a malicious cluster
  administrator;
- what is documented as a property of the design, with a NetworkPolicy as the control: the
  fan-out between agents and control plane is plain HTTP, the agents do not authenticate the
  control plane, and its web interface does not authenticate (docs/config.md, "The
  subscription the agents connect to" and "Overrides, and the web interface"; the chart README);
- the development and test rigs under `deploy/` and `tools/perf/`, which are not released;
- denial of service by sheer log volume beyond the documented ceilings, and findings from
  automated scanners without a demonstrated impact;
- third-party dependencies, unless logagent uses them in a vulnerable way (please report those
  upstream, too).

## Verifying what you run

Releases, images and the chart are signed keylessly with Sigstore and carry build provenance;
see [docs/repository-setup.md](docs/repository-setup.md), "Verifying releases".
