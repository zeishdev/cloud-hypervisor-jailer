# cloud-hypervisor-jailer

`cloud-hypervisor-jailer` is a Linux-only, manifest-driven privilege boundary
for one [Cloud Hypervisor](https://www.cloudhypervisor.org/) process.

It is designed for host orchestrators that need to launch Cloud Hypervisor
microVMs with a boundary comparable to Firecracker's jailer while keeping the
two launchers independently evolvable. It is currently an early release: the
manifest and operational contract may change before a production-stable major
version.

## Security model

The jailer accepts a strict JSON manifest. Before privileged work begins it
validates the manifest version, bounded machine ID, target identity,
Cloud-Hypervisor executable, sandbox-relative paths, cgroup-v2 property
allow-list, resource limits, and mount destinations.

On Linux, `launch` requires root and then:

- creates a new jail root (an existing one is refused), and private mount,
  IPC and UTS namespaces, then pivots into the root;
- mounts only declared non-symlink sources, resolved through file descriptors,
  with `nosuid,noexec` (and `nodev` for single files);
- joins the declared network namespace, or creates an empty one: the VMM never
  runs in the host network namespace;
- joins a per-machine cgroup under the required `cgroup.parent`, which must
  carry finite `memory.max` and `pids.max`, and applies resource limits
  (`mem_lock` for VFIO), with core dumps disabled and `umask 0077`;
- creates jailed KVM, TUN and entropy device nodes, plus `/dev/userfaultfd`
  only when the manifest sets `userfaultfd`;
- recreates only explicitly declared canonical VFIO control/group character
  devices, without bind-mounting host `/dev` or changing host device ownership;
- creates a PID namespace when requested, and with `procfs` mounts a
  `subset=pid` procfs that lists only that namespace (Cloud Hypervisor needs
  `/proc/self/pagemap` after a CopyOnWrite restore);
- clears inherited environment and non-standard file descriptors;
- drops the complete capability bounding set, sets `no_new_privs`, changes to
  a non-root UID/GID, and verifies the drop; and
- execs Cloud Hypervisor with `--seccomp true` forced on.

The jail root stays root-owned. The VMM can write only the API socket's
directory and the writable mounts.

### Mount access

Every mount declares how the VMM identity gets access to its source:

| `access` | Source | Effect on the host inode |
| --- | --- | --- |
| `owned` | regular file or directory private to this machine | chowned and chmodded. Refused, before anything changes, if an entry is hard linked, a symlink or special file, owned by another user, or on a kernel filesystem. Block nodes inside a directory are allowed. |
| `shared` | file, directory or block device used elsewhere too; read-only | none. Files are idmapped to the VMM identity (needs a filesystem with idmapped mount support, such as ext4, XFS or btrfs); block devices get a private node in the jail. |
| `public_read` | regular file that is already root-owned, world-readable and not group/world writable; read-only | none. Bind-mounted as is (no chown, no idmap), so it needs no user namespace and every VM maps the same inode. |
| `host` | PCI sysfs directory under `/sys/bus/pci/devices`; read-only | none |

Linux 5.19 or newer is required.

```mermaid
flowchart LR
  O["Host orchestrator"] -->|"versioned JSON manifest"| V["validate"]
  V -->|"pure checks"| L["launch as root"]
  L --> J["jail\nmount namespace • bind mounts • pivot_root • KVM/TUN/userfaultfd/VFIO"]
  L --> C["cgroup v2\ncontroller delegation • limits • lease"]
  L --> P["process\nnetns/PID ns • rlimits • FD/env cleanup • UID/GID"]
  J --> CH["Cloud Hypervisor\n--seccomp true"]
  C --> CH
  P --> CH
  CH --> G["guest"]
```

The launch sequence preserves a single failure boundary: if a later setup step
fails, the private mount namespace disappears with the launcher process and
the cgroup lease moves the launcher back to its parent before removing the
per-machine leaf. A successful `exec` never drops the lease, so the VMM keeps
its configured cgroup.

```mermaid
sequenceDiagram
  participant O as Host orchestrator
  participant J as cloud-hypervisor-jailer
  participant C as cgroup v2
  participant V as Cloud Hypervisor
  O->>J: launch(manifest)
  J->>J: validate, stage binary, private mounts, pivot_root
  J->>C: delegate controllers, create leaf, apply limits, attach PID
  J->>J: join netns/PID namespace, drop capabilities and UID/GID
  J->>V: exec with seccomp forced on
  Note over J,C: On setup failure, remove leaf cgroup and exit
```

Cloud Hypervisor creates its API socket in a writable directory created inside
the jail. The API socket is not a host bind mount.

This project does not create TAP devices, eBPF policy, images, disks, or
snapshots. It delegates requested cgroup-v2 controllers and applies the
declared leaf limits; the host remains responsible for the parent hierarchy
and capacity policy.

## Build

```sh
cargo build --release --locked
cargo test --locked
```

Release tags publish Linux amd64 and arm64 musl binaries, each with a SHA-256
checksum, as GitHub pre-releases. Promote a release after it has run on KVM.

## Manifest

Use `validate` before handing a manifest to a privileged launcher:

```sh
cloud-hypervisor-jailer validate --manifest /path/to/manifest.json
cloud-hypervisor-jailer launch --manifest /path/to/manifest.json
```

The manifest has a versioned, deny-unknown-fields schema. See the Rust types
in [`src/manifest.rs`](src/manifest.rs) for the current canonical contract. Treat all
paths and arguments as host-orchestrator-controlled inputs; this is not a
safe interface for tenant-provided configuration.

VFIO passthrough is opt-in per manifest. `devices` may contain only the exact
control path `/dev/vfio/vfio` and canonical numeric IOMMU-group paths such as
`/dev/vfio/42`; each destination must be the identical sandbox-relative path.
Group entries require the control device. The jailer verifies every source is
a real character device before pivoting and recreates its major/minor identity
inside the private jail. Arbitrary host devices, symlinks, path aliases,
destination remapping, duplicate nodes, and mounts over `dev/` are rejected.

## Status

CI runs unit tests and root-launched jail tests with a stand-in VMM on native
amd64 and arm64 runners. Validation with Cloud Hypervisor and KVM is manual;
see [docs/testing.md](docs/testing.md).

The detailed module and upstream-comparison rationale is in
[ARCHITECTURE.md](ARCHITECTURE.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
