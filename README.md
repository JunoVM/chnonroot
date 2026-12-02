<!-- Copyright 2026, Dario Casalinuovo.
     SPDX-License-Identifier: LGPL-2.1-or-later -->

# chnonroot

chnonroot runs a command with another directory as its root, like `chroot(1)`, but without
root privileges. It never writes into that directory, and its defaults are harder to escape
than a chroot. `--compat` gives the plain chroot view when a script expects it.

```sh
chnonroot /srv/root /bin/sh
```

## Compared with chroot

Most people run `chroot` through `sudo`. Inside, the command is real root: it can load
modules, mount disks and write raw devices. Breaking out of a chroot as root takes a few
lines of C. chnonroot starts from the opposite end. You run it as yourself, and the command
inside is root only in its own user namespace. If it gets out, it has your user's rights and
nothing more.

For the usual reasons to reach for `sudo chroot` (building software, testing a root
filesystem, running another distribution's tools) chnonroot is the better choice. For real
root work on the host it can't help, and plain `chroot` stays the tool.

### Same as chroot

- The command line of GNU chroot: `--userspec`, `--groups`, `--skip-chdir`, `--help` and
  `--version`.
- With no command it runs `"$SHELL" -i`, or `/bin/sh -i` when `SHELL` is unset.
- Exit codes 125, 126 and 127, otherwise the command's own status.
- User and group names are looked up in NEWROOT's `/etc/passwd` and `/etc/group`.
- Long options can't be abbreviated (GNU chroot accepts `--user` for `--userspec`).

### Better than chroot

- **No sudo.** Any user can run it.
- **A break-out stays small.** Root inside is your user on the host. Root-owned host files
  stay out of reach, setuid programs gain nothing over the host, and nothing can load a module
  or touch a disk.
- **Harder to escape.** chnonroot switches root with `pivot_root` and detaches the old root.
  The classic escape (chroot into a subdirectory, then walk up with `..`) finds nothing, and
  the test suite checks it against a real escape program that does get out of a plain chroot.
  File descriptors above 2 are closed at exec, so a directory left open by the caller is no
  way out either.
- **Less kernel to attack.** A seccomp filter refuses calls no chroot job needs: `bpf`,
  `perf_event_open`, `userfaultfd`, `kexec`, module loading, `keyctl`, `io_uring`, the
  file-handle calls and a few more. 32-bit programs go through the same filter.
- **No keystroke injection.** `TIOCSTI` and `TIOCLINUX` are refused, so the command can't type
  into your shell after it exits.
- **Its own processes.** By default the command gets its own pid namespace and is pid 1 there.
  It can't see, signal or trace your other processes.
- **A clean `/dev`.** By default `/dev` is a small private one (`null`, `zero`, `full`,
  `random`, `urandom`, `tty`, its own `pts` and `shm`), never the host's disks.
- **Containers work inside.** Because the root is switched with `pivot_root`, `unshare -U`,
  rootless podman, bubblewrap, browser sandboxes and a nested chnonroot can all create user
  namespaces inside. A chrooted process can't.
- **Extras:** `--overlay` keeps NEWROOT untouched and sends writes to a separate directory.
  `--bind` and `--bind-ro` share host paths, and `--net`, `--ipc` and `--uts` cut the rest.

### Not possible

- **Device nodes.** The kernel refuses `mknod` in a user namespace, even in your own
  directories. Host devices can be bound in, never created.
- **Loop devices, partition mounts, kernel modules.** These need real root.
- **Repairing the host.** Running `grub-install` on a real disk, fixing a broken install from
  a rescue system and similar jobs need plain `chroot` as root.
- **Changing a rootfs that real root owns.** Files owned by other host users show up as
  `nobody`, so such a tree can be read and run, but `apt` and `dpkg` fail on it. A rootfs
  unpacked or built rootlessly into your subuid range behaves normally.
- **File capabilities for the host.** `setcap` inside writes capabilities tied to the user
  namespace. They work inside, but they mean nothing on the host.

### What it needs

- A kernel with unprivileged user namespaces. Unprivileged overlay mounts (5.11 or newer) are
  needed only for `--overlay`.
- For more than one uid inside: a subuid and subgid range for your user (`/etc/subuid`,
  `/etc/subgid`) and `newuidmap`/`newgidmap`. Without them only uid and gid 0 exist inside,
  chnonroot prints one warning, and `chown`, `--userspec` and `--groups` don't work.
- NEWROOT must be readable by you. chnonroot checks that first and exits 125 otherwise.

### What it isn't

It isn't a sandbox for untrusted code. Every path you bind in is reachable, and with NEWROOT
`/` so are all your files. The network is yours unless you pass `--net`. Root inside a user
namespace still reaches more kernel code than a normal user does (the filter cuts the worst
of it), and there are no cgroup limits and no Landlock rules. For untrusted code use
[juno](https://github.com/JunoVM/JunoVM).

## chnonroot or `juno sh --chroot`?

juno has a chroot mode of its own. `juno sh --chroot DIR` runs a shell with DIR as the whole
world, as your own user, inside a full juno cell:

```sh
juno sh --chroot ./rootfs
juno sh --chroot ./rootfs --as-root apt-get install -y build-essential
juno sh --chroot ./rootfs --overlay make release   # DIR is left untouched
```

The two overlap, and the choice comes down to what the job needs inside:

- **Use chnonroot** when the job needs `sudo`, `mount` or the rest of a normal root
  inside the rootfs, when it should behave like a chroot (`--compat`), or when you just want
  one small binary with no other dependency.
- **Use `juno sh --chroot`** when you want guarantees around the job: memory, pid and time
  limits, Landlock file rules, no network or a network allow-list, a policy file, and later
  the same command in a VM (`--backend qemu`). In exchange there is no `sudo` and no `mount`
  inside, and `--as-root` keeps only the few capabilities `apt` and `dpkg` need.

## Using it as a chroot drop-in

`chnonroot --compat` gives chroot's view of the host: host pids, and the host's `/proc`,
`/sys` and `/dev` bound in. The hardening stays on (`pivot_root`, closed descriptors, the
filter). `--no-seccomp` turns the filter off for a program that needs one of the refused
calls. Everything under "Not possible" still applies.

`debootstrap` should run inside `chnonroot --compat --skip-chdir /` when a subuid range
exists. That's untested. `mmdebstrap --mode=unshare` is the proven way to build a root
filesystem without root.

## How it works

The parent half (`chnonroot.c`) parses the options and checks NEWROOT. It resolves
`--userspec` and `--groups` in NEWROOT's own files, forks, and writes the child's uid and gid
maps (`idmap.c`) during a short socket handshake. After that it only waits and reports the
command's status.

The child half (`setup.c`) creates the user and mount namespaces and mounts the overlay,
`/proc`, `/dev` and the binds. It switches root with `pivot_root`, installs the filter
(`seccomp.c`), sets the user and groups, and execs the command.

Inside the user namespace the process is uid 0 mapped to you. That is the whole trick: the
root switch, the mounts and the exec need no privilege on the host. NEWROOT itself is never
written. chnonroot copies nothing in, not even `resolv.conf`.

## Build

```sh
make                  # builds build/chnonroot, needs only libc
make test
make install PREFIX=/usr/local   # build/chnonroot and the chnonroot.1 man page
```

For a per-user install use `make install PREFIX=$HOME/.local`. `make uninstall` takes it out
again, and `DESTDIR=` works for packaging.

## Usage

```
chnonroot [OPTION]... NEWROOT [COMMAND [ARG]...]
```

| option | meaning |
| --- | --- |
| `--userspec=USER:GROUP` | run as USER and GROUP from NEWROOT's `/etc/passwd` and `/etc/group` (numbers work, either side may be left out). Supplementary groups come from NEWROOT's `/etc/group` plus the user's own gid, never the caller's. Needs a subuid range |
| `--groups=G1,G2,...` | supplementary groups from NEWROOT's `/etc/group`. Needs a subuid range |
| `--skip-chdir` | keep the current directory. Only valid with NEWROOT `/` |
| `--overlay[=UPPER]` | writes go to UPPER, or to a temporary directory that is removed at exit. NEWROOT stays as it was |
| `--compat` | chroot's view: host pids, host `/proc`, `/sys` and `/dev` |
| `--dev` / `--host-dev` | a private minimal `/dev` (the default) or the host's |
| `--proc` / `--host-proc` | a fresh `/proc`, which implies `--pid` (the default), or the host's. `--host-proc` with `--pid` or `--proc` exits 125 |
| `--host-sys` | bind the host's `/sys` (none by default) |
| `--no-seccomp` | don't install the filter |
| `--no-32bit` | kill 32-bit programs with SIGSYS, for roots that have none. Also works with `--no-seccomp` |
| `--pid` | own pid namespace and a fresh `/proc`, the command is pid 1. On by default, off under `--compat` |
| `--net` | own network namespace (only `lo`) |
| `--ipc` | own IPC namespace |
| `--uts` | own hostname |
| `--isolate` | `--pid --net --ipc --uts` |
| `--bind SRC:DST` | bind host SRC on DST, an absolute path below NEWROOT that already exists |
| `--bind-ro SRC:DST` | the same, read-only |
| `--help`, `--version` | print usage or version, exit 0 |

Exit status: 125 when chnonroot itself fails, 126 when the command can't run, 127 when it
isn't found, otherwise the command's status (128 plus the signal number after a signal).

## Testing

`make test` builds a small NEWROOT out of host binaries (`sh`, `cat`, `mkdir`, `id`,
`readlink`, `unshare` and their libraries, plus static helpers from `tests/helper.c` and
`tests/helper32.c`). It downloads nothing and prints one `PASS`, `FAIL` or `SKIP` line per
check. Every command and library is installed under both merged-usr spellings, because on
hosts where `/bin` links to `usr/bin` `command -v sh` says `/usr/bin/sh` while the tests ask
for `/bin/sh`.

The command-line checks run anywhere. The rest needs a host where unprivileged user
namespaces work, and skips as one block where they don't. They cover:

- the exit codes and the default command
- `--userspec`, `--skip-chdir` and `--overlay`
- the pid namespace by default and host pids under `--compat`
- the private `/dev`
- the escape and leaked-descriptor attempts
- the filter, including 32-bit programs and `--no-32bit`
- `TIOCSTI`
- nested user namespaces

## Related projects

- [juno](https://github.com/JunoVM/JunoVM): rootless sandboxes (cells) with limits, policies,
  snapshots and a VM backend; `juno sh --chroot` is its chroot mode.
- [junocode](https://github.com/JunoVM/junocode): an AI coding agent that works inside juno cells.
- [junoworks](https://github.com/JunoVM/junoworks): a local web app for workflows of juno cells
  and junocode agents.
- [xdlinker](https://github.com/JunoVM/xdlinker): build-time code-layout shuffling.

## Licence

LGPL-2.1-or-later. See `LICENSE`.
