## What and why

<!-- One paragraph: the behaviour before, the behaviour after, and why. Link the issue if there is one. -->

Closes #

## How it was tested

<!-- `make test`, `make lint`, `make image && make smoke`; and for BPF or loader
     changes: the kernel version (`uname -r`), whether BPF-LSM was active on
     the node you tested on, plus the relevant event lines. -->

## Checklist

- [ ] Commits are signed off (`git commit -s`, Developer Certificate of Origin)
- [ ] `make test` and `make lint` pass
- [ ] BPF or loader changes were loaded on a real kernel (say which) and the verifier accepted them
- [ ] The chart rendered with `installMode=daemonset` and the raw manifest (`deploy/kubernetes/daemonset.yaml`) still agree, if any of them changed
- [ ] `docs/event.schema.json`, `docs/PROTOCOL.md` and `pkg/serve` still agree, if the protocol changed
- [ ] User-visible changes are described in `CHANGELOG.md` under *Unreleased* and in the docs
