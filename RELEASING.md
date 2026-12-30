# Releasing

A release is one git tag. Everything else is done by
[`release.yml`](.github/workflows/release.yml).

| Artifact | Where | Identity |
|---|---|---|
| Container image | `ghcr.io/ackuity/rogueguard` | tags `X.Y.Z`, `vX.Y.Z`, `sha-<12>`; SBOM + provenance attestations; cosign keyless signature |
| Helm chart | `oci://ghcr.io/ackuity/charts/rogueguard` | chart `version` from `Chart.yaml`; `appVersion` = `X.Y.Z`; cosign signature |
| GitHub Release | `https://github.com/Ackuity/rogueguard/releases/tag/vX.Y.Z` | notes = the `CHANGELOG.md` section; chart `.tgz` attached |
| `main` image | `ghcr.io/ackuity/rogueguard:main`, `:sha-<12>` | every push to `main`, by [`ci.yml`](.github/workflows/ci.yml); not a release |

The install documentation names `pull.ackuity.ai/ackuity/rogueguard` and
`oci://pull.ackuity.ai/ackuity/charts/rogueguard`: a download-counting redirect
to the GHCR paths above (see [`SECURITY.md`](SECURITY.md), "Download
telemetry"). The workflow pushes to and signs on `ghcr.io` directly.

## Versioning

| What | Rule |
|---|---|
| `X.Y.Z` | Semantic Versioning. Before 1.0 a minor may change the command line or the `serve` protocol; `CHANGELOG.md` says so. |
| loader `VERSION` (`src/rogueguard.c`), image tag, chart `appVersion` | the same number, written by `scripts/bump-version.sh` |
| chart `version` (`charts/rogueguard/Chart.yaml`) | independent; bump by hand when templates or values change, patch for a values default, minor for a new value |
| `sha-<12>` | the commit, for pinning |

## Flow

1. On a branch: `make bump-version VERSION=X.Y.Z`. It rewrites the version in
   every file that carries it and turns `## [Unreleased]` into
   `## [X.Y.Z] — <date>`; it fails if any file did not change. Bump the chart
   `version` in `Chart.yaml` if the chart changed. Review `git diff`, commit
   with sign-off, open the PR, merge.
2. Tag the merge commit and push the tag:

   ```bash
   git tag -s vX.Y.Z -m "Rogue Guard X.Y.Z"      # or -a
   git push origin vX.Y.Z
   ```

3. `release.yml` checks that the tag matches the loader `VERSION`, the chart
   `appVersion` and a `CHANGELOG.md` section, then builds and smoke-tests the
   image, pushes and signs it, packages, pushes and signs the chart, and
   creates the GitHub Release.
4. Check the run, then verify from a clean machine (below).

The run is idempotent. A chart version that is already in the registry is not
pushed again, and an existing Release is left alone, so a failed run can be
re-run from the Actions tab. Image tags for a version are overwritten on
re-run with the same source, which is intended.

## Dry run

`Actions → release → Run workflow` with *dry run* on builds the image, runs
the smoke test and packages the chart without pushing anything. Use it after
changing the workflow or the chart.

## Verifying a release

```bash
cosign verify ghcr.io/ackuity/rogueguard:X.Y.Z \
  --certificate-identity-regexp '^https://github.com/Ackuity/rogueguard/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

cosign verify ghcr.io/ackuity/charts/rogueguard:<chart version> \
  --certificate-identity-regexp '^https://github.com/Ackuity/rogueguard/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

docker run --rm ghcr.io/ackuity/rogueguard:X.Y.Z version   # rogueguard X.Y.Z
helm show chart oci://ghcr.io/ackuity/charts/rogueguard --version <chart version>
```

## After the release

- Downstream images that build `FROM ghcr.io/ackuity/rogueguard:<tag>` move
  to the new tag on their own schedule.
- A `## [Unreleased]` heading is already back at the top of `CHANGELOG.md`.
