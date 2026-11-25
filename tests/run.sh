#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# chnonroot tests: one PASS|FAIL|SKIP line each. The command line and NEWROOT validation tests
# run everywhere; the rest needs a real sandbox, so they skip as one block on a host where
# user namespaces cannot start (this workspace cell cannot start cells - expected).

ROOT=$(cd "$(dirname "$0")/.." && pwd)
C=${CHNONROOT:-$ROOT/build/chnonroot}
T=$(mktemp -d "${TMPDIR:-/tmp}/chnonroot-t.XXXXXX")
trap 'rm -rf "$T"' EXIT

pass=0 fail=0 skip=0 r=1

ok()      { echo "PASS $1 - $2"; pass=$((pass + 1)); }
bad()     { echo "FAIL $1 - $2"; fail=$((fail + 1)); }
skp()     { echo "SKIP $1 - $2"; skip=$((skip + 1)); }
check()   { if [ "$r" -eq 0 ]; then ok "$1" "$2"; else bad "$1" "$2"; fi; }
summary() { echo "SUMMARY run.sh: $pass passed, $fail failed, $skip skipped"; }
finish()  { summary; [ "$fail" -eq 0 ]; exit $?; }

if [ ! -x "$C" ]; then
	bad build "$C is missing; run make in $ROOT first"
	finish
fi

# --- a minimal NEWROOT, built from host binaries: no downloads, no host files involved
NR=$T/root
mkdir -p "$NR/bin" "$NR/usr/bin" "$NR/etc" "$NR/proc" "$NR/sys" "$NR/dev" "$NR/tmp" "$NR/mnt"

# On a merged-usr host /bin is a symlink to usr/bin, so command -v sh says /usr/bin/sh while
# the tests - and chnonroot's own default command - ask for /bin/sh; the same goes for
# id/readlink and for libraries under /lib versus /usr/lib. Every spelling is installed in the
# fixture so both answers work.
variants() {
	printf '%s\n' "$1"
	case "$1" in
	/usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib64/*) printf '%s\n' "/${1#/usr/}" ;;
	/bin/*|/sbin/*|/lib/*|/lib64/*)                 printf '%s\n' "/usr$1" ;;
	esac
}

# copy one host command into NEWROOT at its own path and at every merged-usr spelling, together
# with every library ldd reports for it (again at every spelling)
cp_one() {
	local src dep v
	src=$(command -v "$1") || return 1
	[ -f "$src" ] || return 1
	for v in $(variants "$src"); do
		mkdir -p "$NR${v%/*}"
		cp -p "$src" "$NR$v" || return 1
	done
	for dep in $(ldd "$src" 2>/dev/null | grep -oE '/[^ )]+' | sort -u); do
		[ -f "$dep" ] || continue
		for v in $(variants "$dep"); do
			mkdir -p "$NR${v%/*}"
			cp -p "$dep" "$NR$v" 2>/dev/null || :
		done
	done
	return 0
}
cp_one sh || { bad fixture "cannot copy a shell into the test root"; finish; }
# these become COMMAND arguments, so they are the paths *inside* NEWROOT (/usr/bin/id): the
# host spelling "$NR/usr/bin/id" does not exist after the chroot and would exit 127.
IN_ID=""
cp_one id && IN_ID=$(command -v id)
IN_RL=""
cp_one readlink && IN_RL=$(command -v readlink)
cp_one cat		# cat and mkdir run inside NEWROOT in the overlay tests
cp_one mkdir
IN_UNSHARE=""
cp_one unshare && IN_UNSHARE=$(command -v unshare)
HELPER=${HELPER:-$ROOT/build/testhelper}
HAVE_HELPER=0
HELPER32=${HELPER32:-$ROOT/build/testhelper32}
HAVE32=0
[ -x "$HELPER32" ] && "$HELPER32" >/dev/null 2>&1 && cp "$HELPER32" "$NR/bin/testhelper32" && HAVE32=1
if [ -x "$HELPER" ] && "$HELPER" none >/dev/null 2>&1 || [ $? -eq 2 ]; then
	cp "$HELPER" "$NR/bin/testhelper" && HAVE_HELPER=1
fi

# NEWROOT's own passwd/group: --userspec and --groups must resolve in there, not on the host
# %s, not a bare format: printf drops extra arguments when the format has no conversion, which
# used to leave a passwd with only root in it and made every other --userspec user "unknown"
printf '%s\n' 'root:x:0:0:root:/root:/bin/sh' \
              'nobody:x:65534:65534:nobody:/:/bin/sh' \
              'toor:x:4242:4242:toor:/root:/bin/sh' > "$NR/etc/passwd"
printf '%s\n' 'root:x:0:' \
              'nogroup:x:65534:' \
              'toor:x:4242:' > "$NR/etc/group"
printf '#!/bin/sh\nexit 0\n' > "$NR/bin/noexec"
chmod 0644 "$NR/bin/noexec"
mkdir -p "$T/hostdir" "$T/cwd" "$T/tmp"
echo host > "$T/hostdir/marker"
export TMPDIR=$T/tmp		# --overlay makes its temporary directories here
# permissions must follow neither mktemp (which always makes $T 0700) nor the umask (a tight one
# makes every mkdir below it 0700): a --userspec uid other than the owner still has to enter the
# fixture and walk down to the binaries, or the exec fails with 126
chmod -R a+rX "$T"

# --- command line and validation: these run anywhere, no sandbox involved -----
"$C" --help >"$T/help" 2>"$T/e"; rc=$?
{ [ $rc -eq 0 ] && grep -q '^Usage: chnonroot' "$T/help" && [ ! -s "$T/e" ]; }; r=$?
check help "--help exits 0 and prints the usage"

"$C" --version >"$T/e" 2>&1; rc=$?
{ [ $rc -eq 0 ] && grep -q '^chnonroot [0-9]' "$T/e"; }; r=$?
check version "--version exits 0 and prints the version"

"$C" --nosuchoption >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q "unrecognized option '--nosuchoption'" "$T/e"; }; r=$?
check bad-option "a bad option exits 125"

"$C" >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q 'missing NEWROOT operand' "$T/e"; }; r=$?
check missing-newroot "a missing NEWROOT exits 125"

"$C" "$T/not-here" /bin/true >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q 'cannot access' "$T/e"; }; r=$?
check newroot-missing "a missing NEWROOT exits 125"

"$C" "$T/help" /bin/true >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q 'not a directory' "$T/e"; }; r=$?
check newroot-not-dir "a NEWROOT that is not a directory exits 125"

"$C" --skip-chdir /tmp /bin/true >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q 'only valid when NEWROOT is /' "$T/e"; }; r=$?
check skip-chdir-guard "--skip-chdir with NEWROOT other than / exits 125"

"$C" --overlay / /bin/true >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q 'NEWROOT other than /' "$T/e"; }; r=$?
check overlay-root-guard "--overlay with NEWROOT / exits 125"

"$C" --userspec=no-such-user-chnonroot:0 / /bin/true >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q "unknown user 'no-such-user-chnonroot'" "$T/e"; }; r=$?
check userspec-unknown "an unknown --userspec user exits 125"

# the opposite, and it runs everywhere: toor must get past resolution - in this cell the run
# then stops at the namespace, on a capable host it runs the command, but never "unknown user"
out=$("$C" --userspec=toor:0 "$NR" /bin/true 2>&1)
! grep -q "unknown user" <<<"$out"; r=$?
check userspec-known "toor resolves in the fixture passwd"

"$C" --bind "$T/not-here:/x" / /bin/true >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q "cannot bind" "$T/e"; }; r=$?
check bind-src-missing "a missing --bind source exits 125"

"$C" --bind /etc:relative / /bin/true >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q 'absolute path' "$T/e"; }; r=$?
check bind-dst-relative "a relative --bind target exits 125"

"$C" --bind /etc:/../escape / /bin/true >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q "must not contain" "$T/e"; }; r=$?
check bind-dst-dotdot "a '..' --bind target exits 125"

# --- the fixture itself: every spelling the tests and the default command use
missing=""
for p in /bin/sh /usr/bin/sh; do
	[ -x "$NR$p" ] || missing="$missing $p"
done
[ -z "$missing" ]; r=$?
check fixture-shell "the shell sits in NEWROOT at /bin/sh and /usr/bin/sh (missing:$missing)"

missing=""
for dep in $(ldd "$(command -v sh)" 2>/dev/null | grep -oE '/[^ )]+' | sort -u); do
	for v in $(variants "$dep"); do
		[ -f "$NR$v" ] || missing="$missing $v"
	done
done
[ -z "$missing" ]; r=$?
check fixture-libs "every ldd library of the shell is in NEWROOT (missing:$missing)"

missing=""
for t in cat mkdir; do
	p=$(command -v "$t") || p=""
	if [ -z "$p" ]; then
		missing="$missing $t(absent on the host)"
		continue
	fi
	for v in $(variants "$p"); do
		[ -x "$NR$v" ] || missing="$missing $v"
	done
done
[ -z "$missing" ]; r=$?
check fixture-tools "cat and mkdir are in NEWROOT for the overlay tests (missing:$missing)"

not_enterable=$(find "$T" -type d ! -perm -o+x -print | head -3)
[ -z "$not_enterable" ]; r=$?
check fixture-mode "every fixture directory is enterable by a non-owner uid ($not_enterable)"

# the fixture must hold every entry the tests resolve against: a printf that dropped arguments
# used to leave only root behind, which the sandbox tests only notice as a 125 much later
missing=""
for e in root nobody toor; do
	grep -q "^$e:" "$NR/etc/passwd" || missing="$missing passwd:$e"
done
for e in nogroup toor; do
	grep -q "^$e:" "$NR/etc/group" || missing="$missing group:$e"
done
[ -z "$missing" ]; r=$?
check fixture-entries "the fixture passwd and group hold every entry (missing:$missing)"

# --- can a sandbox start at all? --------------------------------------------
if ! command -v unshare >/dev/null 2>&1; then
	skp all "cannot probe this host: unshare(1) is not installed"
	finish
fi
err=$(unshare --user --map-root-user --mount --net --ipc --uts --pid --fork true 2>&1 >/dev/null)
rc=$?
if [ $rc -ne 0 ]; then
	skp all "namespaces cannot start on this host: ${err:-unshare exited $rc}"
	finish
fi

# --- a working sandbox -------------------------------------------------------
"$C" "$NR" /bin/sh -c 'exit 0' >/dev/null 2>&1; rc=$?
[ $rc -eq 0 ]; r=$?
check smoke "the minimal NEWROOT runs a command ($rc)"

# COMMAND's own exit status
"$C" "$NR" /bin/sh -c 'exit 42' >/dev/null 2>&1; rc=$?
[ $rc -eq 42 ]; r=$?
check exit-status "COMMAND's own status passes through ($rc)"

"$C" "$NR" /no/such/command >/dev/null 2>&1; rc=$?
[ $rc -eq 127 ]; r=$?
check exit-127 "a missing COMMAND exits 127 ($rc)"

"$C" "$NR" no-such-command-chnonroot >/dev/null 2>&1; rc=$?
[ $rc -eq 127 ]; r=$?
check exit-127-path "a COMMAND absent from PATH exits 127 ($rc)"

"$C" "$NR" /bin/noexec >/dev/null 2>&1; rc1=$?
"$C" "$NR" noexec >/dev/null 2>&1; rc2=$?
[ $rc1 -eq 126 ] && [ $rc2 -eq 126 ]; r=$?
check exit-126 "an unrunnable COMMAND exits 126 ($rc1, $rc2)"

"$C" --compat "$NR" /bin/sh -c 'kill -9 $$' >/dev/null 2>&1; rc=$?
[ $rc -eq 137 ]; r=$?
check exit-signal "a COMMAND killed by a signal reports 128+9, under --compat as pid 1 ignores it ($rc)"

# the default command: $SHELL -i, or /bin/sh -i when SHELL is unset
out=$(printf 'echo DEFAULT_CMD_OK\nexit 0\n' | env -u SHELL "$C" "$NR" 2>/dev/null); rc=$?
{ [ $rc -eq 0 ] && grep -q DEFAULT_CMD_OK <<<"$out"; }; r=$?
check default-cmd "without COMMAND an interactive shell runs ($rc)"

out=$(printf 'echo SET_SHELL_OK\nexit 0\n' | SHELL=/bin/sh "$C" "$NR" 2>/dev/null); rc=$?
{ [ $rc -eq 0 ] && grep -q SET_SHELL_OK <<<"$out"; }; r=$?
check default-cmd-set "with SHELL set the default command is \$SHELL -i ($rc)"

# --userspec, resolved in NEWROOT's own files
if [ -n "$IN_ID" ]; then
	out=$("$C" --userspec=root:root "$NR" "$IN_ID" -u 2>/dev/null); rc=$?
	{ [ $rc -eq 0 ] && [ "$out" = 0 ]; }; r=$?
	check userspec-root "--userspec=root:root gives uid 0 inside ($out)"

	out=$("$C" --userspec=0:0 "$NR" "$IN_ID" -u 2>/dev/null)
	g=$("$C" --userspec=0:0 "$NR" "$IN_ID" -g 2>/dev/null)
	{ [ -n "$out" ] && [ "$out" = 0 ] && [ "$g" = 0 ]; }; r=$?
	check userspec-numeric "numeric --userspec=0:0 gives uid 0 and gid 0"
else
	skp userspec-root "id(1) cannot be copied from this host"
	skp userspec-numeric "id(1) cannot be copied from this host"
fi

# full id maps (subuid range) versus the single-id fallback and its one warning
full=0
if command -v newuidmap >/dev/null 2>&1 && command -v newgidmap >/dev/null 2>&1 &&
   grep -q "^$(id -un):" /etc/subuid 2>/dev/null &&
   grep -q "^$(id -un):" /etc/subgid 2>/dev/null; then
	full=1
fi
warn=$("$C" "$NR" /bin/sh -c 'exit 0' 2>&1 >/dev/null)
if [ "$full" -eq 1 ]; then
	[ -z "$warn" ]; r=$?
	check no-map-warning "a subuid range gives full id maps without any warning"

	if [ -n "$IN_ID" ]; then
		out=$("$C" --userspec=toor:toor "$NR" "$IN_ID" -u 2>/dev/null); rc=$?
		{ [ $rc -eq 0 ] && [ "$out" = 4242 ]; }; r=$?
		check userspec-full "--userspec=toor:toor becomes uid 4242 inside ($out)"

		out=$("$C" --groups=toor "$NR" "$IN_ID" -G 2>/dev/null); rc=$?
		{ [ $rc -eq 0 ] && [[ " $out " == *" 4242 "* ]]; }; r=$?
		check groups-full "--groups=toor gives the supplementary group 4242 ($out)"

		out=$("$C" --userspec=4242:4242 "$NR" "$IN_ID" 2>/dev/null); rc=$?
		{ [ $rc -eq 0 ] && [ "${out##*groups=}" = "4242(toor)" ]; }; r=$?
		check userspec-groups "with --userspec and no --groups only NEWROOT's groups stay ($out)"
	else
		skp userspec-full "id(1) cannot be copied from this host"
		skp groups-full "id(1) cannot be copied from this host"
		skp userspec-groups "id(1) cannot be copied from this host"
	fi
else
	[ "$(grep -c 'chnonroot: warning:' <<<"$warn")" -eq 1 ] &&
	grep -q 'single-id map' <<<"$warn"; r=$?
	check single-map-warning "without a subuid range exactly one warning is printed"
	skp userspec-full "no subuid range for $(id -un) on this host"
	skp groups-full "no subuid range for $(id -un) on this host"
	skp userspec-groups "no subuid range for $(id -un) on this host"
fi

# --skip-chdir
out=$(cd "$T/cwd" && "$C" --skip-chdir / /bin/sh -c 'pwd -P' 2>/dev/null); rc=$?
{ [ $rc -eq 0 ] && [ "$out" = "$T/cwd" ]; }; r=$?
check skip-chdir "--skip-chdir with NEWROOT / keeps the cwd ($out)"

out=$(cd "$T/cwd" && "$C" / /bin/sh -c 'pwd -P' 2>/dev/null); rc=$?
{ [ $rc -eq 0 ] && [ "$out" = "/" ]; }; r=$?
check chdir-root "without --skip-chdir the cwd becomes / ($out)"

# namespaces: shared with the host by default, separated by --isolate
runns() {	# $1 = extra option (empty for none), $2 = namespace file; NS/RC follow
	NS=$("$C" $1 "$NR" "$IN_RL" "$2" 2>/dev/null); RC=$?
}
if [ -n "$IN_RL" ]; then
	hpid=$(readlink /proc/self/ns/pid)
	hnet=$(readlink /proc/self/ns/net)
	hips=$(readlink /proc/self/ns/ipc)
	huts=$(readlink /proc/self/ns/uts)

	runns --compat /proc/self/ns/pid
	{ [ $RC -eq 0 ] && [ "$NS" = "$hpid" ]; }; r=$?
	check pid-shared "the pid namespace is the host's under --compat"

	runns "" /proc/self/ns/net
	{ [ $RC -eq 0 ] && [ "$NS" = "$hnet" ]; }; r=$?
	check net-shared "the net namespace is the host's by default"

	runns --isolate /proc/self/ns/pid
	{ [ $RC -eq 0 ] && [ -n "$NS" ] && [ "$NS" != "$hpid" ]; }; r=$?
	check isolate-pid "--isolate gets its own pid namespace"

	runns --isolate /proc/self/ns/net
	{ [ $RC -eq 0 ] && [ -n "$NS" ] && [ "$NS" != "$hnet" ]; }; r=$?
	check isolate-net "--isolate gets its own net namespace"

	runns "--compat --pid" /proc/self/ns/pid
	pidns=$NS; rc1=$RC
	runns "--compat --pid" /proc/self/ns/net
	{ [ $rc1 -eq 0 ] && [ $RC -eq 0 ] && [ -n "$pidns" ] && [ "$pidns" != "$hpid" ] \
	    && [ "$NS" = "$hnet" ]; }; r=$?
	check pid-only "--pid gets its own pid namespace and keeps the host's net namespace"

	runns "--compat --net" /proc/self/ns/net
	netns=$NS; rc1=$RC
	runns "--compat --net" /proc/self/ns/pid
	{ [ $rc1 -eq 0 ] && [ $RC -eq 0 ] && [ -n "$netns" ] && [ "$netns" != "$hnet" ] \
	    && [ "$NS" = "$hpid" ]; }; r=$?
	check net-only "--compat --net gets its own net namespace and keeps the host's pid namespace"

	runns --isolate /proc/self/ns/ipc
	ipc=$NS; rc=$RC
	runns --isolate /proc/self/ns/uts
	{ [ $rc -eq 0 ] && [ $RC -eq 0 ] && [ "$ipc" != "$hips" ] && [ "$NS" != "$huts" ]; }; r=$?
	check isolate-ipc-uts "--isolate gets its own ipc and uts namespaces"
else
	for t in pid-shared net-shared isolate-pid isolate-net isolate-ipc-uts pid-only net-only; do
		skp "$t" "readlink(1) cannot be copied from this host"
	done
fi

n=$("$C" --isolate "$NR" /bin/sh -c \
    'if test -d /proc/1; then set -- /proc/[0-9]*; echo $#; else echo no-proc; fi' 2>/dev/null)
rc=$?
{ [ $rc -eq 0 ] && [ "$n" = 1 ]; }; r=$?
check isolate-proc "a fresh /proc shows only COMMAND, as pid 1 ($n pids)"

n=$("$C" --compat --pid "$NR" /bin/sh -c 'echo $$' 2>/dev/null); rc=$?
{ [ $rc -eq 0 ] && [ "$n" = 1 ]; }; r=$?
check pid-only-init "--pid runs COMMAND as pid 1 ($n)"

# the usual chroot setup: host /proc, /sys and /dev, as --compat gives them
"$C" --compat "$NR" /bin/sh -c 'test -r /proc/self/status && test -d /sys && test -e /dev/null'; r=$?
check std-binds "--compat: host /proc, /sys and /dev are visible inside"

# --- the hardened defaults ---------------------------------------------------
# a host-only marker the sandbox must never reach
mkdir -p "$T/marker-dir"; echo m > "$T/marker-dir/marker"; chmod -R a+rX "$T/marker-dir"
if [ "$HAVE_HELPER" -eq 1 ]; then
	out=$("$C" --overlay "$NR" /bin/testhelper dotdot "$T/marker-dir/marker" 2>&1); rc=$?
	[ $rc -eq 0 ]; r=$?
	check escape-chroot-dotdot "the chroot-and-.. escape finds no host file ($out)"

	out=$("$C" "$NR" /bin/testhelper fchdir 9 9<"$T/marker-dir" 2>&1); rc=$?
	[ $rc -eq 0 ]; r=$?
	check escape-fd "an fd to a host directory is closed inside ($out)"

	if command -v script >/dev/null 2>&1; then
		out=$(script -qec "$C $NR /bin/testhelper tiocsti" /dev/null </dev/null 2>&1); rc=$?
		{ [ $rc -eq 0 ] && grep -q 'Operation not permitted' <<<"$out"; }; r=$?
		check tiocsti-blocked "TIOCSTI on a pty fails with EPERM ($(echo $out))"
	else
		skp tiocsti-blocked "script(1) is not installed"
	fi

	out=$("$C" "$NR" /bin/testhelper bpf 2>&1); rc=$?
	[ $rc -eq 0 ]; r=$?
	check bpf-blocked "bpf(2) fails with EPERM from the filter ($out)"

	out=$("$C" --no-seccomp "$NR" /bin/testhelper bpf 2>&1); rc=$?
	if [ $rc -eq 0 ]; then	# the kernel itself says EPERM: ask a call it never refuses
		out=$("$C" --no-seccomp "$NR" /bin/testhelper handle 2>&1); rc=$?
	fi
	[ $rc -ne 0 ] && [ $rc -ne 2 ]; r=$?
	check no-seccomp-bpf "--no-seccomp: the call is not stopped by the filter ($out)"
else
	for t in escape-chroot-dotdot escape-fd tiocsti-blocked bpf-blocked no-seccomp-bpf; do
		skp "$t" "the static test helper is not built (make build/testhelper)"
	done
fi

if [ "$HAVE32" -eq 1 ] && [ "$HAVE_HELPER" -eq 1 ]; then
	out=$("$C" "$NR" /bin/testhelper32 bpf 2>&1); rc1=$?
	"$C" "$NR" /bin/testhelper32 getpid >/dev/null 2>&1; rc2=$?
	{ [ $rc1 -eq 0 ] && [ $rc2 -eq 0 ]; }; r=$?
	check i386-filtered "i386: bpf via int 0x80 gets EPERM, getpid works ($rc1 $rc2)"

	"$C" "$NR" /bin/testhelper32 >/dev/null 2>&1; rc=$?
	[ $rc -eq 0 ]; r=$?
	check i386-allowed "a 32-bit program runs with the default filter ($rc)"

	"$C" --no-32bit "$NR" /bin/testhelper32 >/dev/null 2>&1; rc1=$?
	"$C" --no-32bit "$NR" /bin/testhelper bpf >/dev/null 2>&1; rc2=$?
	{ [ $rc1 -eq 159 ] && [ $rc2 -eq 0 ]; }; r=$?
	check no-32bit "--no-32bit kills the 32-bit program with SIGSYS ($rc1) and runs 64-bit ones ($rc2)"

	"$C" --no-seccomp --no-32bit "$NR" /bin/testhelper32 >/dev/null 2>&1; rc1=$?
	out=$("$C" --no-seccomp --no-32bit "$NR" /bin/testhelper bpf 2>&1); rc2=$?
	{ [ $rc1 -eq 159 ] && ! grep -q 'Operation not permitted' <<<"$out"; }; r=$?
	check no-seccomp-no-32bit "--no-seccomp --no-32bit: only the 32-bit ABI is denied ($rc1, $out)"
else
	for t in i386-filtered i386-allowed no-32bit no-seccomp-no-32bit; do
		skp "$t" "no 32-bit helper: cc -m32 -static does not work on this host"
	done
fi

if [ -n "$IN_UNSHARE" ]; then
	"$C" "$NR" "$IN_UNSHARE" -U /bin/sh -c "exit 0" >/dev/null 2>&1; rc=$?
	[ $rc -eq 0 ]; r=$?
	check nested-userns "a user namespace can be created inside ($rc)"
else
	skp nested-userns "unshare(1) cannot be copied from this host"
fi

n=$("$C" "$NR" /bin/sh -c 'echo $$' 2>/dev/null); rc=$?
if [ -n "$IN_RL" ]; then
	ns=$("$C" "$NR" "$IN_RL" /proc/self/ns/pid 2>/dev/null)
	{ [ $rc -eq 0 ] && [ "$n" = 1 ] && [ -n "$ns" ] && [ "$ns" != "$hpid" ]; }; r=$?
else
	{ [ $rc -eq 0 ] && [ "$n" = 1 ]; }; r=$?
fi
check default-pid "COMMAND is pid 1 of its own pid namespace by default ($n)"

out=$("$C" "$NR" /bin/sh -c '
	echo x > /dev/null || exit 1
	test -e /dev/sda && exit 2
	for n in null zero full random urandom tty pts/ptmx; do test -e /dev/$n || exit 3; done
	test -L /dev/ptmx -a -L /dev/fd -a -L /dev/stdin || exit 4
	m=0; while read -r a b c; do [ "$b" = /dev/pts ] && m=1; done < /proc/self/mounts
	[ $m -eq 1 ] || exit 5
	echo ok > /dev/shm/t && test -s /dev/shm/t || exit 6' 2>&1); rc=$?
[ $rc -eq 0 ]; r=$?
check default-dev "private /dev: null writable, no disks, devpts and shm work ($rc $out)"

n=$("$C" "$NR" /bin/sh -c 'set -- /sys/* /sys/.[!.]*; [ $# -eq 2 ] && [ ! -e "$1" ] && echo empty' 2>&1)
{ [ "$n" = empty ] && [ -z "$(ls -A "$NR/sys")" ]; }; r=$?
check default-no-sys "/sys is not mounted by default ($n)"

"$C" --compat "$NR" /bin/sh -c 'test -d /sys/kernel && test -e /dev/console' \
	>/dev/null 2>&1; rc=$?
if [ -n "$IN_RL" ]; then
	ns=$("$C" --compat "$NR" "$IN_RL" /proc/self/ns/pid 2>/dev/null)
	{ [ $rc -eq 0 ] && [ "$ns" = "$hpid" ]; }; r=$?
else
	[ $rc -eq 0 ]; r=$?
fi
check compat-mode "--compat: host pid namespace, host /sys visible, host /dev bound ($rc)"

"$C" --host-proc --pid "$NR" /bin/true >/dev/null 2>"$T/e"; rc=$?
{ [ $rc -eq 125 ] && grep -q 'contradicts' "$T/e"; }; r=$?
check host-proc-pid-refused "--host-proc with --pid exits 125 ($rc)"

out=$("$C" "$NR" /bin/sh -c '[ ! -e /proc/self/fd/7 ] && echo closed' 7</dev/null 2>&1)
[ "$out" = closed ]; r=$?
check fds-closed "an inherited fd 7 is not open inside ($out)"

out=$("$C" "$NR" /bin/sh -c 'read -r l < /proc/self/stat; set -- ${l##*) }; echo "$$ $4"' </dev/null 2>&1)
{ [ -n "$out" ] && [ "${out% *}" = "${out#* }" ]; }; r=$?
check setsid-noninteractive "with stdin from /dev/null COMMAND leads its own session ($out)"

# --bind and --bind-ro
out=$("$C" --bind "$T/hostdir:/mnt" "$NR" /bin/sh -c 'while read -r l; do echo "$l"; done < /mnt/marker' 2>/dev/null); rc=$?
{ [ $rc -eq 0 ] && [ "$out" = host ]; }; r=$?
check bind "a --bind SRC:DST binds the host directory below NEWROOT ($out)"

# one run must execute (it proves --bind-ro itself starts fine), the next must not be able to
# write through the bind - neither depends on how the shell survives a failed redirection
out=$("$C" --bind-ro "$T/hostdir:/mnt" "$NR" /bin/sh -c 'echo RAN' 2>/dev/null); rc1=$?
"$C" --bind-ro "$T/hostdir:/mnt" "$NR" /bin/sh -c 'echo changed > /mnt/marker' >/dev/null 2>&1
{ [ $rc1 -eq 0 ] && [ "$out" = RAN ] && [ "$(cat "$T/hostdir/marker")" = host ]; }; r=$?
check bind-ro "--bind-ro runs COMMAND but keeps it from writing through the bind"

# NEWROOT must stay untouched; the manifest skips other filesystems (the binds)
manifest() { (cd "$1" && find . -xdev -mindepth 1 -printf '%y %m %p %s %T@\n' | LC_ALL=C sort); }
if find "$NR" -maxdepth 0 -printf x >/dev/null 2>&1; then
	before=$(manifest "$NR")
	"$C" "$NR" /bin/sh -c 'exit 0' >/dev/null 2>&1; rc=$?
	after=$(manifest "$NR")
	{ [ $rc -eq 0 ] && [ "$before" = "$after" ]; }; r=$?
	check no-write "a plain run writes nothing into NEWROOT (no resolv.conf, no caches)"

	before=$(manifest "$NR")
	"$C" --overlay "$NR" /bin/sh -c \
		'echo new > /newfile; mkdir /newdir; echo x > /etc/resolv.conf' >/dev/null 2>&1; rc=$?
	after=$(manifest "$NR")
	{ [ $rc -eq 0 ] && [ "$before" = "$after" ]; }; r=$?
	check overlay-unchanged "--overlay leaves NEWROOT untouched ($rc)"

	out=$("$C" --overlay "$NR" /bin/sh -c 'echo via > /f; cat /f' 2>/dev/null); rc=$?
	{ [ $rc -eq 0 ] && [ "$out" = via ]; }; r=$?
	check overlay-works "COMMAND sees its own changes through the overlay ($out)"

	up=$T/up
	before=$(manifest "$NR")
	"$C" --overlay="$up" "$NR" /bin/sh -c 'echo fromup > /f' >/dev/null 2>&1; rc=$?
	after=$(manifest "$NR")
	{ [ $rc -eq 0 ] && [ "$(cat "$up/f" 2>/dev/null)" = fromup ] && [ "$before" = "$after" ]; }
	r=$?
	check overlay-upper "--overlay=UPPER keeps changes in UPPER and NEWROOT alone"

	left=$(find "$T" -maxdepth 1 -name '.chnonroot-work.*' -print | head -1)
	[ -z "$left" ]; r=$?
	check overlay-work "the temporary work directory is removed again ($left)"

	left=$(find "$TMPDIR" -mindepth 1 -print 2>/dev/null | head -3 | tr '\n' ' ')
	[ -z "$left" ]; r=$?
	check overlay-temp "the temporary overlay is removed again ($left)"
else
	for t in no-write overlay-unchanged overlay-works overlay-upper overlay-work overlay-temp; do
		skp "$t" "find(1) has no -printf on this host"
	done
fi

finish
