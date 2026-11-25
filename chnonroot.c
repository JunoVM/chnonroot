/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * chnonroot: a rootless, hardened alternative to chroot(8), with --compat as the drop-in
 * mode. Parent half: command line,
 * validation of NEWROOT, --userspec/--groups resolution in it, the overlay directories, the
 * id-map handshake and COMMAND's exit status. The sandbox itself is setup.c's chno_child().
 */

#include "chnonroot.h"
#include "idmap.h"

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHNONROOT_VERSION "0.1.0"
#define MAX_LIST 64	/* --bind and --groups options */

/* --overlay directories this process created; every exit path removes them again */
static char *tmp_dirs[4];
static int   ntmp_dirs;

static void cleanup_tmp(void)
{
	for (int i = 0; i < ntmp_dirs; i++)
		chno_rmtree(tmp_dirs[i]);
}

static void remember_tmp(char *dir)
{
	if (ntmp_dirs == (int)(sizeof tmp_dirs / sizeof tmp_dirs[0]))
		chno_die("too many temporary directories");
	tmp_dirs[ntmp_dirs++] = dir;
}

void chno_die(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("chnonroot: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
	exit(CHNO_SELF);
}

void chno_fail(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("chnonroot: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
	_exit(CHNO_SELF);
}

char *chno_join(const char *root, const char *sub)
{
	size_t a = strcmp(root, "/") ? strlen(root) : 0, b = strlen(sub);
	char *p = malloc(a + b + 1);

	if (!p) {
		fputs("chnonroot: out of memory\n", stderr);
		_exit(CHNO_SELF);
	}
	memcpy(p, root, a);
	memcpy(p + a, sub, b + 1);
	return p;
}

void chno_block_tty(void)
{
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGQUIT);
	sigprocmask(SIG_BLOCK, &set, NULL);
}

static void usage(FILE *out)
{
	fputs(
"Usage: chnonroot [OPTION]... NEWROOT [COMMAND [ARG]...]\n"
"Run COMMAND with NEWROOT as its root directory, without privileges.\n"
"\n"
"      --compat           behave as chroot(8): host pids, host /proc /sys /dev\n"
"      --dev, --host-dev  private minimal /dev (default), or the host's\n"
"      --proc, --host-proc  fresh /proc with own pid namespace (default), or\n"
"                         the host's (contradicts --pid)\n"
"      --host-sys         bind the host's /sys (not mounted by default)\n"
"      --no-seccomp       do not install the syscall denylist\n"
"      --no-32bit         deny the whole 32-bit system call ABI\n"
"  --userspec=USER:GROUP  run COMMAND as USER and GROUP, resolved in NEWROOT's\n"
"                         /etc/passwd and /etc/group (numbers are accepted)\n"
"  --groups=G1,G2,...     supplementary groups for COMMAND, as with --userspec\n"
"  --skip-chdir           keep the current directory; NEWROOT must be /\n"
"      --overlay[=UPPER]  run over an overlay: NEWROOT stays untouched, changes\n"
"                         go to UPPER or to a temporary directory that is removed\n"
"      --pid              own pid namespace (the default; --compat: host's)\n"
"      --net              own net namespace\n"
"      --ipc              own ipc namespace\n"
"      --uts              own uts namespace\n"
"      --isolate          all four of --pid --net --ipc --uts\n"
"      --bind SRC:DST     bind host SRC on DST, an absolute path in NEWROOT\n"
"      --bind-ro SRC:DST  like --bind, but read-only\n"
"      --help             display this help and exit\n"
"      --version          output version information and exit\n"
"\n"
"With no COMMAND, run \"$SHELL\" -i (or /bin/sh -i when SHELL is unset).\n"
"Exit status: 125 when chnonroot itself fails, 126 when COMMAND is not\n"
"runnable, 127 when COMMAND is not found, otherwise COMMAND's own status.\n", out);
}

static void version(void)
{
	printf("chnonroot %s\n"
	       "Copyright 2026, Dario Casalinuovo.\n"
	       "SPDX-License-Identifier: LGPL-2.1-or-later\n", CHNONROOT_VERSION);
}

/* "--name" alone or as "--name=..." */
static int opt_is(const char *a, const char *name)
{
	size_t n = strlen(name);

	return !strncmp(a, name, n) && (a[n] == 0 || a[n] == '=');
}

/* the value of a value-taking option: after "=", or the next argument */
static const char *opt_value(const char *a, const char *name, int argc, char **argv, int *i)
{
	const char *eq = strchr(a, '=');

	if (eq)
		return eq + 1;
	if (*i + 1 >= argc)
		chno_die("option '%s' requires an argument\nTry 'chnonroot --help' for more information.",
			 name);
	return argv[++*i];
}

/* the id of NAME in ROOT/FILE, whose lines are "name:whatever:id:..."; -1 when absent */
static long id_in(const char *root, const char *file, const char *name)
{
	char *path = chno_join(root, file);
	FILE *fp = fopen(path, "re");
	char line[512];
	long id = -1;

	if (!fp)
		return -1;
	while (fgets(line, sizeof line, fp)) {
		char *c1 = strchr(line, ':'), *c2, *end;
		size_t n;

		if (!c1)
			continue;
		n = (size_t)(c1 - line);
		if (strncmp(line, name, n) || name[n])
			continue;
		c2 = strchr(c1 + 1, ':');
		if (!c2)
			continue;
		id = strtol(c2 + 1, &end, 10);
		if (end == c2 + 1)	/* malformed field: never let it read as uid 0 */
			id = -1;
		break;
	}
	fclose(fp);
	return id;
}

/* a plain number is taken as-is, anything else is looked up in NEWROOT's file */
static long resolve(const char *root, const char *file, const char *name, const char *what)
{
	char *end;
	long id = strtol(name, &end, 10);

	if (!name[0])
		chno_die("empty %s", what);
	if (name[0] && !*end) {
		if (id < 0 || id > INT_MAX)
			chno_die("%s '%s' is not a valid id", what, name);
		return id;
	}
	id = id_in(root, file, name);
	if (id < 0 || id > INT_MAX) {
		char *path = chno_join(root, file);

		chno_die("unknown %s '%s' in %s", what, name, path);
	}
	return id;
}

/* NEWROOT's passwd record for WHO - a name or a number: its name and primary gid go into the
 * caller's buffers, -1 when there is no such record. */
static int passwd_rec(const char *root, const char *who, char *name, size_t namelen, long *gid)
{
	char *path = chno_join(root, "/etc/passwd");
	FILE *fp = fopen(path, "re");
	char line[512], *end;
	long want = strtol(who, &end, 10);
	int bynum = who[0] && !*end, rc = -1;

	if (!who[0] || !fp)
		return -1;
	while (fgets(line, sizeof line, fp)) {
		char *c1 = strchr(line, ':'), *c2, *c3, *c4, *ue;
		size_t n;

		if (!c1 || !(c2 = strchr(c1 + 1, ':')) || !(c3 = strchr(c2 + 1, ':')) ||
		    !(c4 = strchr(c3 + 1, ':')))
			continue;
		if (bynum) {
			long u = strtol(c2 + 1, &ue, 10);

			if (ue == c2 + 1 || u != want)
				continue;
		} else {
			n = (size_t)(c1 - line);
			if (strncmp(line, who, n) || who[n])
				continue;
		}
		n = (size_t)(c1 - line);
		if (n >= namelen)
			n = namelen - 1;
		memcpy(name, line, n);
		name[n] = 0;
		*gid = strtol(c3 + 1, NULL, 10);
		rc = 0;
		break;
	}
	fclose(fp);
	return rc;
}

/* The supplementary groups NEWROOT's /etc/group gives NAME: every group whose member list
 * mentions NAME, plus the own gid - so that a --userspec run carries the groups the sandbox
 * says it has and never the ones inherited from the host process chnonroot forked. */
static int *groups_of(const char *root, const char *name, long gid, int *n)
{
	char *path = chno_join(root, "/etc/group");
	FILE *fp = fopen(path, "re");
	char line[512];
	int *g = malloc(sizeof *g), cnt = 0;

	*n = 0;
	if (!g)
		chno_die("out of memory");
	g[cnt++] = (int)gid;	/* the user's own gid is always one of its groups */
	if (!fp) {
		*n = cnt;
		return g;	/* no group file: own gid only */
	}
	while (fgets(line, sizeof line, fp)) {
		char *c1 = strchr(line, ':'), *c2, *c3, *nl, *tok, *save = NULL;
		long gg;

		if (!c1 || !(c2 = strchr(c1 + 1, ':')) || !(c3 = strchr(c2 + 1, ':')))
			continue;
		gg = strtol(c2 + 1, NULL, 10);
		if (gg < 0 || gg > INT_MAX)
			continue;
		if ((nl = strchr(c3 + 1, '\n')))
			*nl = 0;
		if ((nl = strchr(c3 + 1, '\r')))
			*nl = 0;
		for (tok = strtok_r(c3 + 1, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
			int *grown;
			int dup = 0;

			if (strcmp(tok, name))
				continue;
			for (int i = 0; i < cnt; i++)
				if (g[i] == (int)gg)
					dup = 1;
			if (dup)
				break;
			grown = realloc(g, ((size_t)cnt + 1) * sizeof *g);
			if (!grown)
				chno_die("out of memory");
			g = grown;
			g[cnt++] = (int)gg;
			break;
		}
	}
	fclose(fp);
	*n = cnt;
	return g;
}

/* USER, GROUP or both ("user", "user:group", ":group"), an absent side stays unchanged */
static void parse_userspec(const char *root, const char *spec, struct chno_opts *o)
{
	char *copy = strdup(spec), *colon;

	if (!copy)
		chno_die("out of memory");
	colon = strchr(copy, ':');
	if (colon)
		*colon = 0;
	if (!colon && !copy[0])
		chno_die("--userspec needs a user or a group");
	if (colon && !copy[0] && !colon[1])
		chno_die("--userspec needs a user or a group");
	if (copy[0])
		o->uid = (int)resolve(root, "/etc/passwd", copy, "user");
	if (colon && colon[1])
		o->gid = (int)resolve(root, "/etc/group", colon + 1, "group");
}

/* --groups: G1,G2,... from NEWROOT's /etc/group, numbers as they are */
static void parse_groups(const char *root, const char *list, struct chno_opts *o)
{
	char *copy = strdup(list), *save = NULL, *tok;
	int *g = NULL;

	if (!copy)
		chno_die("out of memory");
	for (tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		int *grown;

		if (o->ngroups == MAX_LIST)
			chno_die("too many groups in '--groups=%s'", list);
		grown = realloc(g, ((size_t)o->ngroups + 1) * sizeof *g);
		if (!grown)
			chno_die("out of memory");
		g = grown;
		g[o->ngroups] = (int)resolve(root, "/etc/group", tok, "group");
		o->ngroups++;
	}
	if (!o->ngroups)
		chno_die("--groups needs at least one group");
	o->groups = g;
}

/* true when the path contains a ".." component */
static int has_dotdot(const char *dst)
{
	const char *p = dst;

	while ((p = strstr(p, "/.."))) {
		if (p[3] == 0 || p[3] == '/')
			return 1;
		p += 3;
	}
	return 0;
}

/* SRC:DST, the target is an absolute path below NEWROOT; the source is resolved later */
static void add_bind(struct chno_opts *o, const char *val, int ro)
{
	const char *colon = strchr(val, ':');
	struct chno_bind *b;

	if (!colon)
		chno_die("--bind needs SRC:DST ('%s' has no ':')", val);
	if (colon[1] != '/')
		chno_die("bind target '%s' must be an absolute path", colon + 1);
	if (has_dotdot(colon + 1))
		chno_die("bind target '%s' must not contain '..'", colon + 1);
	if (o->nbinds == MAX_LIST)
		chno_die("too many --bind options");
	o->binds = realloc(o->binds, ((size_t)o->nbinds + 1) * sizeof *o->binds);
	if (!o->binds)
		chno_die("out of memory");
	b = &o->binds[o->nbinds++];
	b->src = strndup(val, (size_t)(colon - val));
	b->dst = strdup(colon + 1);
	b->ro = ro;
	if (!b->src || !b->dst)
		chno_die("out of memory");
}

/* mkdir -p; the returned copy is the caller's to keep */
static char *mkdir_p(const char *path)
{
	char *copy = strdup(path);

	if (!copy)
		chno_die("out of memory");
	if (!copy[0])
		chno_die("empty directory name");
	for (char *p = copy + 1; *p; p++) {
		if (*p != '/')
			continue;
		*p = 0;
		if (mkdir(copy, 0755) && errno != EEXIST)
			chno_die("cannot create '%s': %s", copy, strerror(errno));
		*p = '/';
	}
	if (mkdir(copy, 0755) && errno != EEXIST)
		chno_die("cannot create '%s': %s", copy, strerror(errno));
	return copy;
}

static char *mk_tmpdir(const char *tmpl)
{
	char *d = strdup(tmpl);

	if (!d)
		chno_die("out of memory");
	if (!mkdtemp(d))
		chno_die("cannot create a temporary directory from '%s': %s", tmpl, strerror(errno));
	return d;
}

/* --overlay without UPPER: upper and work below a temporary dir; with UPPER: the upper is the
 * given directory and only the work dir next to it is temporary. */
static void setup_overlay(const char *upper, struct chno_opts *o)
{
	const char *tmpdir = getenv("TMPDIR");

	if (!tmpdir || !*tmpdir)
		tmpdir = "/tmp";
	if (!strcmp(o->newroot, "/"))
		chno_die("--overlay needs a NEWROOT other than /");
	if (upper) {
		char *up = mkdir_p(upper), *base, *slash;
		char *real = realpath(up, NULL);

		if (!real)
			chno_die("cannot resolve '%s': %s", up, strerror(errno));
		if (!strcmp(real, "/"))
			chno_die("--overlay upper directory must not be /");
		o->upper = real;
		base = strdup(real);
		if (!base)
			chno_die("out of memory");
		slash = strrchr(base, '/');
		if (slash && slash != base)
			*slash = 0;
		else if (slash)
			slash[1] = 0;
		o->work = mk_tmpdir(chno_join(base, "/.chnonroot-work.XXXXXX"));
		remember_tmp((char *)o->work);
		return;
	}
	{
		char *stage = mk_tmpdir(chno_join(tmpdir, "/chnonroot.XXXXXX"));

		o->upper = chno_join(stage, "/upper");
		o->work = chno_join(stage, "/work");
		if (mkdir((char *)o->upper, 0755) || mkdir((char *)o->work, 0755))
			chno_die("cannot prepare the overlay in '%s': %s", stage, strerror(errno));
		remember_tmp(stage);
	}
}

/* the status the child reports: its own exit code, or 128 + signal */
static int child_status(pid_t pid)
{
	int st = CHNO_SELF << 8;

	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	if (WIFSIGNALED(st))
		return 128 + WTERMSIG(st);
	return WEXITSTATUS(st);
}

int main(int argc, char **argv)
{
	struct chno_opts o;
	const char *userspec = NULL, *grouplist = NULL, *upper = NULL;
	char *default_argv[3], why[256], tok = 0;
	int overlay = 0, i, argi, sv[2];
	int compat = 0, dev = 0, host_dev = 0, proc = 0, host_proc = 0, host_sys = 0;
	int no_seccomp = 0, no_32bit = 0, want_pid = 0;
	pid_t pid;

	memset(&o, 0, sizeof o);
	o.uid = o.gid = -1;
	signal(SIGPIPE, SIG_IGN);
	atexit(cleanup_tmp);

	for (i = 1; i < argc; i++) {
		char *a = argv[i];

		if (a[0] != '-' || a[1] == 0)
			break;			/* NEWROOT, then COMMAND */
		if (!strcmp(a, "--")) {
			i++;
			break;
		}
		if (!strcmp(a, "--help")) {
			usage(stdout);
			return 0;
		}
		if (!strcmp(a, "--version")) {
			version();
			return 0;
		}
		if (!strcmp(a, "--skip-chdir")) {
			o.skip_chdir = 1;
			continue;
		}
		if (!strcmp(a, "--isolate")) {
			o.ns |= CHNO_NS_PID | CHNO_NS_NET | CHNO_NS_IPC | CHNO_NS_UTS;
			want_pid = 1;
			continue;
		}
		if (!strcmp(a, "--pid")) {
			o.ns |= CHNO_NS_PID;
			want_pid = 1;
			continue;
		}
		if (!strcmp(a, "--compat")) {
			compat = 1;
			continue;
		}
		if (!strcmp(a, "--dev")) {
			dev = 1;
			continue;
		}
		if (!strcmp(a, "--host-dev")) {
			host_dev = 1;
			continue;
		}
		if (!strcmp(a, "--proc")) {
			proc = 1;
			continue;
		}
		if (!strcmp(a, "--host-proc")) {
			host_proc = 1;
			continue;
		}
		if (!strcmp(a, "--host-sys")) {
			host_sys = 1;
			continue;
		}
		if (!strcmp(a, "--no-32bit")) {
			no_32bit = 1;
			continue;
		}
		if (!strcmp(a, "--no-seccomp")) {
			no_seccomp = 1;
			continue;
		}
		if (!strcmp(a, "--net")) {
			o.ns |= CHNO_NS_NET;
			continue;
		}
		if (!strcmp(a, "--ipc")) {
			o.ns |= CHNO_NS_IPC;
			continue;
		}
		if (!strcmp(a, "--uts")) {
			o.ns |= CHNO_NS_UTS;
			continue;
		}
		if (opt_is(a, "--overlay")) {
			overlay = 1;
			if (a[9] == '=' && a[10])
				upper = a + 10;
			continue;
		}
		if (opt_is(a, "--userspec")) {
			userspec = opt_value(a, "--userspec", argc, argv, &i);
			continue;
		}
		if (opt_is(a, "--groups")) {
			grouplist = opt_value(a, "--groups", argc, argv, &i);
			continue;
		}
		if (opt_is(a, "--bind-ro")) {
			add_bind(&o, opt_value(a, "--bind-ro", argc, argv, &i), 1);
			continue;
		}
		if (opt_is(a, "--bind")) {
			add_bind(&o, opt_value(a, "--bind", argc, argv, &i), 0);
			continue;
		}
		chno_die("unrecognized option '%s'\nTry 'chnonroot --help' for more information.", a);
	}
	argi = i;

	/* the mode: secure defaults, or --compat for chroot's own view; explicit options win */
	if (dev && host_dev)
		chno_die("--dev contradicts --host-dev");
	if (host_proc && (want_pid || proc))
		chno_die("--host-proc contradicts --pid and --proc: the host's /proc shows host pids");
	if (proc)
		o.ns |= CHNO_NS_PID;
	if (!compat && !host_proc)
		o.ns |= CHNO_NS_PID;
	o.devmode = host_dev ? CHNO_M_HOST : dev || !compat ? CHNO_M_FRESH : CHNO_M_HOST;
	o.procmode = host_proc ? CHNO_M_HOST : (o.ns & CHNO_NS_PID) ? CHNO_M_FRESH :
		     compat ? CHNO_M_HOST : CHNO_M_NONE;
	o.sysmode = host_sys || compat ? CHNO_M_HOST : CHNO_M_NONE;
	o.seccomp = !no_seccomp;
	o.no32 = no_32bit;

	/* operands */
	if (argi >= argc)
		chno_die("missing NEWROOT operand\nTry 'chnonroot --help' for more information.");
	o.newroot = argv[argi++];
	if (argi < argc) {
		o.argv = &argv[argi];
	} else {
		const char *sh = getenv("SHELL");

		if (!sh || !*sh)
			sh = "/bin/sh";
		default_argv[0] = (char *)sh;
		default_argv[1] = (char *)"-i";
		default_argv[2] = NULL;
		o.argv = default_argv;
	}

	/* validation, all before the first fork so that a plain mistake exits 125 at once */
	{
		struct stat st;

		if (stat(o.newroot, &st) < 0)
			chno_die("cannot access '%s': %s", o.newroot, strerror(errno));
		if (!S_ISDIR(st.st_mode))
			chno_die("cannot change root directory to '%s': not a directory", o.newroot);
		if (access(o.newroot, R_OK | X_OK) < 0)
			chno_die("cannot read '%s': %s", o.newroot, strerror(errno));
	}
	{
		char *rp = realpath(o.newroot, NULL);

		if (!rp)
			chno_die("cannot resolve '%s': %s", o.newroot, strerror(errno));
		o.newroot = rp;
	}
	if (o.skip_chdir && strcmp(o.newroot, "/"))
		chno_die("--skip-chdir is only valid when NEWROOT is /");
	if (userspec)
		parse_userspec(o.newroot, userspec, &o);
	if (grouplist)
		parse_groups(o.newroot, grouplist, &o);
	for (i = 0; i < o.nbinds; i++) {
		char *rp = realpath(o.binds[i].src, NULL);

		if (!rp)
			chno_die("cannot bind '%s': %s", o.binds[i].src, strerror(errno));
		o.binds[i].src = rp;
	}
	if (overlay)
		setup_overlay(upper, &o);

	/* full id maps need a subuid range; without one a single-id map and one warning */
	o.full_idmap = chno_idmap_full_available(why, sizeof why);
	if (!o.full_idmap)
		fprintf(stderr,
			"chnonroot: warning: %s; falling back to a single-id map: only uid and gid"
			" 0 exist inside, so chown, apt and dpkg will not work\n", why);

	/* --userspec without --groups: the supplementary groups come from NEWROOT's /etc/group
	 * for that user and never from the host process chnonroot forked. Needs the gid range
	 * of a full map - a single-id map has setgroups disabled and keeps the inherited ones. */
	if (userspec && !grouplist && o.full_idmap) {
		char who[16], name[64] = "";
		long pgid = -1, own;

		snprintf(who, sizeof who, "%d", o.uid < 0 ? 0 : o.uid);
		passwd_rec(o.newroot, who, name, sizeof name, &pgid);
		own = o.gid >= 0 ? o.gid : (pgid >= 0 ? pgid : 0);
		o.groups = groups_of(o.newroot, name, own, &o.ngroups);
	}

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
		chno_die("socketpair: %s", strerror(errno));
	fflush(NULL);
	pid = fork();
	if (pid < 0)
		chno_die("fork: %s", strerror(errno));
	if (pid == 0) {
		close(sv[0]);
		chno_child(&o, sv[1]);
	}
	close(sv[1]);
	chno_block_tty();

	if (read(sv[0], &tok, 1) != 1) {	/* the child gave up, its message is on stderr */
		close(sv[0]);
		return child_status(pid);
	}
	{
		char err[256] = "";

		if (chno_idmap_write(pid, o.full_idmap, err, sizeof err)) {
			fprintf(stderr, "chnonroot: cannot write the id maps: %s\n", err);
			close(sv[0]);
			kill(pid, SIGKILL);
			child_status(pid);
			return CHNO_SELF;
		}
	}
	if (write(sv[0], &tok, 1) != 1) {	/* only when the child vanished meanwhile */
		close(sv[0]);
		return child_status(pid);
	}
	close(sv[0]);
	return child_status(pid);
}
