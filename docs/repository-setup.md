# Repository setup (maintainers)

One-time settings for `github.com/kaiburjack/logagent` that cannot live in the repository
itself. Paths refer to the repository's **Settings** unless noted.

## 1. General (before the first push of the workflows)

Make these settings **before pushing the workflows to `main`**: that push already runs the
Release workflow, which needs the `release` environment and the permission to open the release
PR. Do section 4 now as well, and section 6 if you use the GitHub App. The ruleset (section 3)
comes after the first push, once the workflows have run and their check names are selectable.

- *General → Pull Requests*: allow **squash merging** only, with *Default commit message* =
  **Pull request title** (the title is the Conventional Commit release-please reads). Disable
  merge commits and rebase merging. Enable *Allow auto-merge* (section 3a) and *Automatically
  delete head branches*.
- *Actions → General*: *Workflow permissions* = **Read repository contents and packages
  permissions** (every workflow declares what it needs), and **allow GitHub Actions to create
  and approve pull requests** (release-please opens the release PR with `GITHUB_TOKEN` unless
  the App from section 6 is configured). Optionally *Require actions to be pinned to a
  full-length commit SHA*.
- *Environments*: create **`release`** with *Deployment branches and tags* = **Selected
  branches and tags**, with one rule for the branch `main`; no required reviewers (it runs on
  every push to main). It holds the optional App secret (section 6).

## 2. First push and first release

1. The first push of the workflows to `main` builds the **toolchain image** first
   (`.github/workflows/toolchain.yml`: LLVM, GCC and cppcheck from source, per architecture on
   a native runner). That takes hours, once; CI, the nightly run and the Release workflow wait
   for it, and later runs find it by its tag (the tree hash of `deploy/dev/toolchain/`) and
   never rebuild it until that directory changes.
2. release-please opens a release PR only for commits whose type it releases (`feat`, `fix`,
   `perf`, `revert`, `deps`); with nothing but hidden types such as `chore:`, `ci:` or `docs:`
   since the last release it opens none. The **first release is 0.1.0** (`"initial-version"` in
   `release-please-config.json`); the manifest's `0.0.0` and the `0.0.0` in
   `charts/logagent/Chart.yaml` only mark "unreleased". To start at another version, add a
   footer line `Release-As: X.Y.Z` to a commit body.
3. The release PR `chore(main): release 0.1.0` carries the CHANGELOG and the version in
   `.release-please-manifest.json` and `charts/logagent/Chart.yaml` (`version`, `appVersion`
   and the image of `artifacthub.io/images`). Merge it (squash) to release; see section 7.

## 3. Ruleset for `main`

*Rules → Rulesets → New branch ruleset*, enforcement **Active**, target the default branch:

- **Restrict deletions** and **Block force pushes**.
- **Require linear history**.
- **Require a pull request before merging**: 1 approval (or 0 for a solo maintainer), dismiss
  stale approvals, require conversation resolution, *Allowed merge methods* = **Squash**.
- **Require status checks to pass**, with these checks (source: GitHub Actions). Leave
  *Require branches to be up to date before merging* **off**: the merge queue below does that
  job. With it on, every merge to `main` makes the other PRs out of date, and auto-merge
  (Dependabot, section 3a) stalls until someone updates each branch by hand.

  | Check | Workflow | Notes |
  |---|---|---|
  | `ci-ok` | CI | aggregates all CI jobs; jobs skipped because their area did not change count as passed |
  | `lint-ok` | Lint | zizmor, actionlint, shellcheck, hadolint, yamllint, version sync, gitleaks (full history), pint over the alert rules, Semgrep |
  | `pr-title` | PR title | Conventional Commit title |
  | `dependency-review` | Dependency review | vulnerable or new risky dependencies |
  | `analyze (actions)` | CodeQL | optional but recommended; the C sources are not analysed by CodeQL (codeql.yml says why), `make analyze` covers them in CI |

  Run each workflow once (open a test PR) before adding its checks, so the names are
  selectable.
- **Require code scanning results** (CodeQL, *High or higher*) if desired.
- **Require merge queue**: *Merge method* **Squash** (the queue's squash commit takes the PR
  title, like a manual squash merge), *Build concurrency* e.g. 5, *Only merge non-failing pull
  requests*, *Status check timeout* e.g. 90 minutes (above CI's longest job). The queue builds
  each PR on top of `main` plus the PRs ahead of it and runs the required checks on that
  `merge_group` commit: every required workflow also runs on `merge_group` (`ci-ok` and
  `lint-ok` with all jobs, the CI path filter treating it like a push; `pr-title` passes there
  because the title was checked on the PR; `dependency-review` compares the queue's base and
  head; CodeQL analyses the merge commit).
- Bypass list: empty. (release-please never pushes to `main` directly; it merges through the
  release PR like everyone else.)

A tag ruleset for `v*` (restrict updates and deletions) protects published tags. If you also
restrict *creation*, add the App (or *GitHub Actions*) to its bypass list, because the Release
workflow creates the tag.

## 3a. Dependabot auto-merge

`.github/workflows/dependabot-auto-merge.yml` approves Dependabot's patch and minor updates
and, **with the GitHub App from section 6**, enables auto-merge (`gh pr merge --auto`) with the
App's token: once the PR's checks pass, GitHub adds it to the merge queue, which merges it
after the checks pass again on top of `main`. It also approves **digest-only updates**: a
container image whose tag stays and whose digest changes (the distroless base of the glibc
image, published as `latest`). Dependabot reports no update type for those; the workflow
accepts them only when every changed line of the diff differs in nothing but `sha256:`
digests. Majors (which the Dependabot groups leave to PRs of their own), version changes
Dependabot could not classify, and anything that fails a check wait for a human.

**Without the App** the workflow only approves, and comments on the PR (once) that a
maintainer must add it to the merge queue. It does not enable auto-merge with `GITHUB_TOKEN`:
a merge-queue entry made with that token would most likely trigger no `merge_group` workflows
(events caused by `GITHUB_TOKEN` start no workflows), so the required checks would never
report and the PR would sit in the queue until it times out.

Every new commit on the PR is judged again. When it is not eligible (Dependabot updated a
grouped PR in place with a major, say, or someone else pushed to the branch), the run turns
auto-merge off (`gh pr merge --disable-auto`), takes the PR out of the merge queue, and
dismisses its own earlier approvals (best effort; *dismiss stale approvals* in the ruleset does
it too). An approval or auto-merge for an earlier commit never merges a later one.

It needs:

- *General → Pull Requests → Allow auto-merge*: on.
- *Actions → General → Allow GitHub Actions to create and approve pull requests*: on
  (section 1). The approval comes from `github-actions[bot]` and counts for the ruleset's
  required approval. If it is off, the workflow warns, and the PR needs a human approval.
- Required status checks in the ruleset (section 3): without them auto-merge would merge
  immediately.
- The App from section 6, for auto-merge (see above), with its key as a Dependabot secret.
- The workflow runs on `pull_request` for PRs opened by `dependabot[bot]`, whose runs GitHub
  grants the `contents: write` and `pull-requests: write` the job asks for. It approves and
  enables auto-merge only in runs triggered by Dependabot itself; a run triggered by someone
  else (a maintainer pushing to the Dependabot branch) only revokes, as above. The approval
  and auto-merge are tied to the commit the run checked (`commit_id`, `--match-head-commit`):
  with *dismiss stale approvals*, a later push needs a human review.

To turn auto-merge off, disable the workflow (*Actions → Dependabot auto-merge → Disable
workflow*).

## 4. Security features

*Security* (or *Advanced Security*):

- **Private vulnerability reporting**: enable (SECURITY.md points to it).
- **Dependency graph**, **Dependabot alerts** and **Dependabot security updates**: enable.
  Version updates come from `.github/dependabot.yml`.
- **Secret scanning** and **Push protection**: enable.
- **Code scanning**: CodeQL runs from `.github/workflows/codeql.yml` (do *not* enable "default
  setup", it conflicts with the workflow). zizmor and OpenSSF Scorecard upload SARIF into code
  scanning as well. Scorecard's Vulnerabilities check runs osv-scanner over the dependency
  manifests; an advisory that does not apply is recorded, with its reason and a date to look
  again, in an `osv-scanner.toml` beside the manifest (`tools/kube-linter` has one).
- Optional: **Immutable releases**. They are compatible with the release flow: release-please
  creates a *draft*, the workflow uploads every asset and publishes the release last.

## 5. GHCR packages

The workflows publish four packages into the owner's namespace. Each starts private; give
each, in *Packages* → the package → *Package settings*:

- **Change visibility → Public**, so `docker pull`, `helm install` and `cosign verify` work
  anonymously, and so pull requests from forks, whose token cannot read a private package, can
  run their C jobs in the toolchain image;
- **Connect repository** → `kaiburjack/logagent`, and under *Manage Actions access* give the
  repository **Write** access (the workflows push with `GITHUB_TOKEN`).

The packages:

- `logagent-toolchain`: the first push to `main` (section 2). Tagged by content and named by
  digest everywhere; no cleanup policy for its tags (every CI run of a commit needs the one
  its tree names), but its BuildKit cache tags may be pruned.
- `logagent`: every push to `main` publishes `edge` and `sha-<short>`. A cleanup policy for
  untagged and `sha-*` versions older than a few months is fine (keep release tags).
- `charts/logagent` (`oci://ghcr.io/kaiburjack/charts/logagent`): the first release. No cleanup
  policy: every version is a release.
- `logagent-signatures`: every push to `main`, beside `logagent`. The cosign signatures of the
  images and the chart, each under a tag named after the digest it signs (`sha256-<hex>`);
  `COSIGN_REPOSITORY` names this package (section 8). They have a package of their own because
  GHCR has no referrers API: in the image's package a signature would be a tag pushed after
  the image's own, and the package page offers the newest tag as the command to pull. A
  signature may be cleaned up with the version it signs, not before.

## 6. Optional: a GitHub App token (release PRs and Dependabot merges)

Pull requests opened with the default `GITHUB_TOKEN` **do not trigger workflows**, so the
release PR gets no CI checks and, with required checks, cannot be merged without an admin
bypass (you can also close and reopen it, or push an empty commit to it, to trigger CI). Tags
and releases created with `GITHUB_TOKEN` don't trigger workflows either, which is why the
release build runs inside the same workflow run (gated on `release_created`).

The same goes for auto-merge requested with `GITHUB_TOKEN` (section 3a): the merge queue's
`merge_group` checks most likely never start, and the push to `main` runs no workflows. That is
why the Dependabot workflow only enables auto-merge with the App's token. One App covers both:
with its token the release PR runs CI like any other PR, and a Dependabot PR goes through the
merge queue on its own and runs CI, Lint and Release on `main`.

1. Create a GitHub App (*Developer settings → GitHub Apps*): no webhook; repository
   permissions **Contents: Read and write**, **Pull requests: Read and write**, **Issues: Read
   and write** (labels), **Workflows: Read and write** (GitHub refuses an App's merge of a PR
   that changes `.github/workflows/` without it, e.g. a Dependabot actions update),
   **Metadata: Read**. Install it on `kaiburjack/logagent` only.
2. Add the repository **variable** `CI_APP_CLIENT_ID` (the App's client ID; *Secrets and
   variables → Actions → Variables*, at repository level so both workflows see it).
3. Add a generated private key (PEM) as the **secret** `CI_APP_PRIVATE_KEY` twice: as an
   environment secret of `release` (for release-please), and as a **Dependabot secret**
   (*Secrets and variables → Dependabot*). Runs triggered by Dependabot see only Dependabot
   secrets, never Actions or environment secrets, so the auto-merge workflow needs that copy.
   Rotate both together.

Both workflows use the App token when the variable is set. release-please uses it for the
whole job, else `GITHUB_TOKEN`. The auto-merge workflow uses it only for `gh pr merge --auto`
(the approval stays with `GITHUB_TOKEN`, a different identity from the one that merges);
without it, that workflow approves only and asks for a manual enqueue. With the variable set
but the Dependabot secret missing, the auto-merge job fails instead of falling back.

Trade-off: the App can write to the repository's contents, so its key is a credential worth
protecting (environment secret restricted to `main`, a Dependabot secret that only workflows
referencing it receive, rotate it, no other installations). A fine-grained PAT would work too,
but is tied to a person and expires; the App is preferred. Without either, releases still
work, with two manual steps: the release PR's CI needs the nudge above, and a maintainer adds
each approved Dependabot PR to the merge queue (section 3a).

## 7. What a release does and how to recover

Merging the release PR triggers the Release workflow on `main`:

1. `release-please` creates the `vX.Y.Z` tag and a **draft** release with the changelog.
2. `toolchain` names the toolchain image by digest (it exists already; see section 2).
3. `binaries` cross-compiles the static musl binaries for amd64 and arm64 in that image
   (`make static`), checks that the runner's own says `-V` = the version, and archives each
   with the README and the licences of what it is made of: `logagent-X.Y.Z-linux-<arch>.tar.gz`,
   with the commit's time, sorted entries and no owners.
4. `assets` packages the Helm chart (`logagent-X.Y.Z.tgz`, with the helm pinned in
   `tools/go.mod`), writes `checksums.txt` over the archives and the chart, signs it keylessly
   (`checksums.txt.sigstore.json`), attests build provenance for every file in it, and uploads
   all of it into the draft.
5. `image` builds `linux/amd64` + `linux/arm64` from `Containerfile`, pushes `X.Y.Z`, `X.Y`, `X`
   (from 1.0), `latest`, `edge` and `sha-<short>` with BuildKit SBOM/provenance in the index,
   signs the digest with cosign into `logagent-signatures` and records a GitHub attestation.
   `sha-<short>` and the `org.opencontainers.image.revision` label name the commit built;
   `edge` only moves when that commit is the head of `main`.
6. `chart` checks the chart package against `checksums.txt`, pushes it to
   `oci://ghcr.io/kaiburjack/charts`, signs its digest with cosign into `logagent-signatures`
   and records a GitHub attestation.
7. `publish-release` un-drafts the release (the notes list the image and chart digests).

Every job builds the commit the release is tagged at (release-please's `sha` output, which the
`release-please` job passes on as `revision`), not the head of `main`.

If a job fails, fix the cause and use **Re-run failed jobs** on that run (the outputs of
`release-please` are kept). If the fix needs a new commit, or the run is otherwise lost, run the
Release workflow manually (*Actions → Release → Run workflow*, branch `main`) with **tag**
`vX.Y.Z`: it checks that the input looks like a version, that the release is still a draft and
that the tag's commit is on `main` (a tag can name any commit; only reviewed, tested ones are
released), then builds, signs and publishes that tag's commit exactly like the original run (no
`edge`/`sha-` image tags, so those keep pointing at `main`). It moves `latest`, `X.Y` and `X` to
that release, so use it for the newest release only. Do not delete the tag: release-please
would not create it again.

Every push to `main` also runs `image`, which publishes `edge` and `sha-<short>` (version
`<last release>-dev-<short sha>`).

## 8. Verifying releases

Install [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) v3 (with v2.6,
`cosign verify` finds the image's and the chart's signatures only when given
`--new-bundle-format`) and the [GitHub CLI](https://cli.github.com/). The signing identity is
the Release workflow on `main`, and the signatures of the image and the chart are in a package
of their own (section 5), which `COSIGN_REPOSITORY` names:

```sh
IDENTITY='^https://github\.com/kaiburjack/logagent/\.github/workflows/release\.yml@refs/heads/main$'
ISSUER='https://token.actions.githubusercontent.com'
export COSIGN_REPOSITORY=ghcr.io/kaiburjack/logagent-signatures
```

**Binaries:** download the archive, `checksums.txt` and `checksums.txt.sigstore.json` from the
release, then:

```sh
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
sha256sum --ignore-missing -c checksums.txt     # macOS: shasum -a 256 --ignore-missing -c checksums.txt
gh attestation verify logagent-0.1.0-linux-amd64.tar.gz --repo kaiburjack/logagent
```

**Image:**

```sh
cosign verify ghcr.io/kaiburjack/logagent:0.1.0 \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
gh attestation verify oci://ghcr.io/kaiburjack/logagent:0.1.0 --repo kaiburjack/logagent
docker buildx imagetools inspect ghcr.io/kaiburjack/logagent:0.1.0 --format '{{ json .SBOM }}'   # BuildKit SBOM
```

Pin the digest that `cosign verify` reports (`ghcr.io/kaiburjack/logagent@sha256:…`) in
deployments; the chart takes it as `image.digest`.

**Helm chart** (the OCI artifact; the release asset `logagent-0.1.0.tgz` is the same file and
covered by `checksums.txt`):

```sh
cosign verify ghcr.io/kaiburjack/charts/logagent:0.1.0 \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
gh attestation verify oci://ghcr.io/kaiburjack/charts/logagent:0.1.0 --repo kaiburjack/logagent
helm pull oci://ghcr.io/kaiburjack/charts/logagent --version 0.1.0   # prints the digest
```

## 9. Things only GitHub can verify

These cannot be tested locally; check them after the first pushes:

- the toolchain image build on GitHub's runners (hours, within the job limit), its publication
  and the BuildKit registry cache, and every later run finding it by tag;
- the first release PR, tag, draft → published release, assets and signature;
- GHCR publishing, package visibility and `cosign verify` against GHCR, for the image and the
  chart (`helm push` with `GITHUB_TOKEN` to the `charts/logagent` package, its signature in
  `logagent-signatures` and its attestation);
- that the release archives are reproducible: a rebuild of a tag in the toolchain image the
  release used gives the same `checksums.txt` lines;
- the chart job's kind cluster on the runner (scripts/chart-smoke.sh is verified on a local
  kind cluster on a Podman machine);
- the cache split: pull requests and the merge queue only restore, pushes to `main` (and
  nightly runs) save (*Actions → Caches*): one `tools-…` entry per set of tools and tool
  modules, whose hit installs no Go; one `fuzz-corpus-…` entry a night, which CI's fuzz job
  reads; one `trivy-db-…` entry a day; `cppcheck-…` entries per toolchain;
- the toolchain image's zstd layers pulled by the C jobs' containers and by BuildKit in the
  image and chart jobs;
- Dependabot auto-merge: the approval counting for the ruleset; with the App token, auto-merge
  enqueueing the PR in the merge queue after the checks, the `merge_group` checks reporting for
  that entry, a digest-only refresh being auto-merged, and push workflows running after the
  merge; without the App, the approval plus the "enqueue by hand" comment; a Dependabot update
  of a grouped PR to a major turning auto-merge off and leaving the queue; `vars` visible to
  Dependabot runs;
- the merge queue: the squash commit's message is the PR title, and the required checks report
  on `merge_group`;
- Dependabot picking up `tools/go.mod`, `tools/kube-linter/go.mod`, `tools/images.Dockerfile`,
  `tools/python/requirements.txt` (hashes included), the Containerfiles, the chart's test image
  and the composite actions in `.github/actions/`;
- a manual Release run with `tag` (recovery);
- `dorny/paths-filter` on pull requests (docs-only PRs skip every CI job and `ci-ok` passes);
- attestations (`gh attestation verify`);
- the Scorecard publication and the code scanning uploads.
