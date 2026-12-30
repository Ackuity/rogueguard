# Security policy

Rogue Guard is a security control that runs with elevated privileges on every
node it is deployed to. Bugs in it matter more than in most software. Please
report them privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on this repository, or
<https://github.com/Ackuity/rogueguard/security/advisories/new>.

Please include the Rogue Guard version, the kernel (`uname -r`), the LSM list
(`cat /sys/kernel/security/lsm`), how the sensor was started, and a
reproduction. A bypass report is most useful with the exact command run inside
the agent container and the event (or absence of an event) that resulted.

We acknowledge reports within three business days and aim to publish a fix and
an advisory within 90 days of the report, sooner for actively exploited issues.
We credit reporters in the advisory unless they prefer otherwise.

## What counts

In scope:

- A way for a process in a confined cgroup to perform an action the
  documentation says is blocked in block mode (see `docs/CAPABILITIES.md`), other
  than the limitations listed in `docs/THREAT-MODEL.md`.
- A way for a confined process to disable, tamper with or evade the sensor
  (maps, pins, the `serve` protocol).
- Privilege escalation or memory-safety bugs in the loader or the Kubernetes
  driver.
- Vulnerable dependencies that affect the shipped binaries or image.

Out of scope: the documented limitations (32-bit syscall ABI, exec denylist by
basename, token matched by path name, open loopback, privileged or
`CAP_SYS_ADMIN` agent containers, pins lost on reboot, kernel 0-days), and
anything reachable because the operator allowlisted it (a wildcard on a
shared-tenant domain, for example).

## Supported versions

Security fixes go into the latest minor release (`0.x`). Older releases are not
patched; upgrade the image tag.

## Verifying what you run

Release images on `ghcr.io/ackuity/rogueguard` and charts on
`oci://ghcr.io/ackuity/charts/rogueguard` are signed with Sigstore cosign
(keyless, GitHub Actions identity); images also carry SBOM and provenance
attestations:

```bash
cosign verify ghcr.io/ackuity/rogueguard:<tag> \
  --certificate-identity-regexp '^https://github.com/Ackuity/rogueguard/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

cosign verify ghcr.io/ackuity/charts/rogueguard:<chart version> \
  --certificate-identity-regexp '^https://github.com/Ackuity/rogueguard/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`pull.ackuity.ai/ackuity/rogueguard:<tag>` and
`oci://pull.ackuity.ai/ackuity/charts/rogueguard`, the names the install
documentation uses (with a `c/<channel>` or `t/<id>` segment in front of
`ackuity/`), redirect to these GHCR paths and resolve to the same digests;
verify with the `ghcr.io` name, where the signatures are stored.

## Download telemetry

`pull.ackuity.ai` is a redirect run by Ackuity. It serves no bytes: a manifest
request is answered with the manifest fetched from `ghcr.io`, and every blob
request is redirected there. Ackuity logs the request metadata a registry sees:
time, path and tag, user agent and client IP address. The address is deleted
after 90 days. A `c/<channel>` segment in the path says which documentation
the command was copied from; a `t/<id>` segment is the install id of a command
copied from ackuity.ai, where it is linked to the visitor who copied it.
Requests with `DNT: 1` or `Sec-GPC: 1` are not logged. Nothing in the sensor,
the loader or the Kubernetes driver sends anything anywhere. To opt out, drop
the segment or pull from `ghcr.io` directly:

```bash
helm install rogueguard oci://ghcr.io/ackuity/charts/rogueguard \
  --set image.repository=ghcr.io/ackuity/rogueguard ...
```

The identity is the workflow file in this repository
(`.github/workflows/image.yml` for images, `release.yml` for charts); anything
signed by another identity is not ours.
