# Licensing

Rogue Guard is free software under the GNU General Public License. Two GPL
variants apply, split along the kernel boundary.

| Part | Files | License |
|---|---|---|
| eBPF program (runs inside the kernel) | `src/rogueguard.bpf.c` | **GPL-2.0-only OR MIT** (dual; the kernel sees the string `Dual MIT/GPL`) |
| Everything else: loader, Go packages and driver, build files, chart, manifests, docs | `src/rogueguard.c`, `src/vmlinux_compat.h`, `cmd/`, `pkg/`, `Makefile`, `Dockerfile`, `scripts/`, `charts/`, `deploy/`, `docs/`, `examples/` | **GPL-2.0-or-later** (GNU GPL version 2, or at your option any later version) |

Full texts: [`LICENSE`](LICENSE) (GPLv2, the text behind both SPDX identifiers),
[`LICENSES/GPL-2.0-or-later.txt`](LICENSES/GPL-2.0-or-later.txt),
[`LICENSES/GPL-2.0-only.txt`](LICENSES/GPL-2.0-only.txt),
[`LICENSES/MIT.txt`](LICENSES/MIT.txt). Every source file starts with an
`SPDX-License-Identifier` line. Attribution, trademarks and third-party notices
are in [`NOTICE`](NOTICE).

## Why the BPF program is dual-licensed

The Linux kernel only lets a BPF program use GPL-only helpers, and attach to
LSM and tracing hooks at all, if the program declares a GPL-compatible license.
`SEC("license") = "Dual MIT/GPL"` is one of the strings the kernel accepts
(`Dual BSD/GPL`, `Dual MIT/GPL` and `Dual MPL/GPL` are the dual forms; `MIT`
alone is not). The GPL option satisfies the kernel; the MIT option lets anyone
reuse the kernel-side source under permissive terms.

## Why the rest is GPL-2.0-or-later

The userspace side is GPL so that improvements to the sensor stay free
software. Version 2 is the kernel world's convention and the same text as the
BPF program's GPL option. The "or any later version" clause matters for the Go
driver: it links Kubernetes client libraries and other modules under the Apache
License 2.0, which is compatible with GPL version 3 but not with GPL version 2
alone. A driver binary that includes them is therefore conveyed under the terms
of GPL version 3; the source files themselves stay `GPL-2.0-or-later`.

## What this means in practice

- **Running the binary or the image.** The loader and driver are GPL-2.0-or-later;
  keep `LICENSE` and `NOTICE` with any redistribution and offer the
  corresponding source (this repository, at the tag the image was built from).
  The BPF object embedded in the loader is yours under MIT or GPL-2.0, at your
  choice.
- **Modifying the BPF program.** Your changes may be under either of its
  licenses. Keep a GPL-compatible `SEC("license")` string or the kernel will
  refuse to load it.
- **Importing `pkg/serve` or `pkg/discovery`**, or linking any other part of the
  Go code into your program: your program becomes a work based on GPL code and
  the GPL applies to it when you distribute it.
- **Writing your own driver** that runs `rogueguard serve` as a separate
  process and talks to it over the stdin/stdout line protocol
  ([`docs/PROTOCOL.md`](docs/PROTOCOL.md)): two programs communicating at arm's
  length through pipes with a simple data protocol are separate programs in the
  sense of the GPL FAQ, so your driver's license is your own. The same holds for
  a userspace program that talks to the BPF side over the map and ring-buffer
  ABI, which is not a derivative work of the kernel-side program. If you
  distribute the sensor together with such a program, the GPL still governs the
  sensor itself.
- **Contributing.** Contributions are accepted under the license of the file
  they change and need a Developer Certificate of Origin sign-off
  (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).
- **Dependencies.** libbpf is LGPL-2.1 OR BSD-2-Clause and is linked
  dynamically. Go dependencies are under Apache-2.0, MIT, BSD and ISC terms (see
  each module's LICENSE file); the Apache-2.0 ones are what the "or later"
  clause accommodates. The project does not take AGPL dependencies.

This file describes the mechanical kernel behaviour and the project's licensing
posture. It is not legal advice; confirm your own distribution model with
counsel.
