# Rules for this repository

Short, checkable rules for contributors and coding agents. The longer reasons
live in `CONTRIBUTING.md`, `docs/ARCHITECTURE.md` and `RELEASING.md`.

- Repeatable tasks MUST be `make` targets (`make help`); CI runs the same
  targets. Add a target rather than documenting an ad hoc command.
- Every source file MUST carry an SPDX header: `GPL-2.0-or-later` everywhere except
  `src/rogueguard.bpf.c`, which is `GPL-2.0-only OR MIT` (the kernel string
  `Dual MIT/GPL` in that file MUST NOT change).
- The version MUST only change through `scripts/bump-version.sh`
  (`make bump-version VERSION=X.Y.Z`). Loader `VERSION`, image tag and chart
  `appVersion` are one number; chart `version` is bumped by hand in
  `charts/rogueguard/Chart.yaml` when templates or values change.
- A user-visible change MUST add a line under *Unreleased* in `CHANGELOG.md`
  in the same pull request.
- Commits MUST be signed off (`git commit -s`, Developer Certificate of Origin).
- A change to `src/rogueguard.bpf.c` or `src/rogueguard.c` MUST be loaded on
  a real kernel before the pull request is opened; the PR MUST state
  `uname -r` and whether `bpf` was in `/sys/kernel/security/lsm`. BPF-side work
  MUST stay O(1) per hook.
- `docs/event.schema.json`, `docs/PROTOCOL.md` and the types in `pkg/serve`
  MUST change together; a `ready` or event field added in C MUST appear in all
  three.
- `charts/rogueguard` rendered with `installMode=daemonset` and
  `deploy/kubernetes/daemonset.yaml` MUST render the same objects;
  `examples/values-openai.yaml` MUST stay a valid values file for the chart
  (`make chart-lint` renders both modes and it).
- Public documentation MUST NOT use internal Ackuity product names; the sensor
  is described on its own, with Ackuity as the maintainer.
- The product name in prose is **Rogue Guard**; the slug in code, paths, images,
  charts, labels and commands is `rogueguard`.
- GitHub Actions MUST be pinned to a commit SHA with the version in a trailing
  comment; images in CI MUST be pinned to a tag.
- Comments say why, not what; no file-level banners that list call graphs.
- C follows Linux kernel style (`.clang-format` for new code; existing files
  are not reflowed wholesale); Go is `gofmt` and `.golangci.yml` clean; new Go
  dependencies need a reason in the PR.
