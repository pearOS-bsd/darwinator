/*
 * macOS only: the evaluator of darwinator (src/sb_eval.c) against Sandbox.kext.  A child enters a profile of our own, compiled by the
 * Mac's libsandbox; the parent asks the kernel (sandbox_check) and asks the evaluator about the same byte code.  Every answer must be
 * the same.  cc -o sbdiff sbdiff.c ../../src/sb_eval.c -lsandbox && ./sbdiff
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/stat.h>
#include <sys/wait.h>

#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../src/sb_eval.h"

struct prof { char *name; unsigned char *data; size_t len; };
extern struct prof *sandbox_compile_string(const char *, void *, char **);
extern int sandbox_apply(struct prof *);
extern int sandbox_check(pid_t, const char *, int, ...);

#define	D	"/private/tmp/sbdiff"
#define	NOREPORT 0x40000000

static const char *const profiles[] = {
	"(version 1)(deny default)",
	"(version 1)(allow default)",
	"(version 1)(deny default)(allow file-read* (literal \"" D "/a\"))",
	"(version 1)(deny default)(allow file-read* (literal \"" D "/a\") (literal \"" D "/ab\") (literal \"" D "/dir/x.txt\"))",
	"(version 1)(deny default)(allow file-write* (subpath \"" D "/dir\"))(allow file-read-metadata (prefix \"" D "/d\"))",
	"(version 1)(deny default)(allow file-read-data (regex #\"^" D "/dir/[a-z0-9]+\\.(txt|dat)$\"))",
	"(version 1)(deny default)(allow file-read-data (regex #\"/x[.]t.t$\"))",
	"(version 1)(deny default)(allow file-read-data (regex #\"^" D "/(dir/)*a+b?$\"))",
	"(version 1)(deny default)(allow file-read-data (regex #\"^" D "/.*/x\\.txt\"))",
	"(version 1)(allow default)(deny file-read-data (subpath \"" D "\"))(allow file-read-data (literal \"" D "/ab\"))",
	"(version 1)(deny default)(allow file-read-data (require-all (subpath \"" D "\") (require-not (literal \"" D "/a\")) (vnode-type REGULAR-FILE)))",
	"(version 1)(deny default)(allow file-read-data (require-any (literal \"" D "/A\") (subpath \"" D "/DIR\")))",
	"(version 1)(deny default)(allow mach-lookup (global-name \"com.example.one\") (global-name-prefix \"org.x.\"))(allow mach-register (local-name \"loc\"))",
	"(version 1)(deny default)(allow mach-lookup (global-name-regex #\"^com[.]apple[.]foo\") (global-name \"com.Example.Two\"))",
	"(version 1)(deny default)(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.shm.x\") (ipc-posix-name-regex #\"^abc[.]\"))",
	"(version 1)(deny default)(allow process-exec (literal \"/bin/ls\"))(allow process-fork)",
	"(version 1)(deny default)(allow file-read-data (regex #\"(dir/)*[a-cx][^a-y]?$\") (regex #\"^" D "/(a|ab|b)+$\"))",
	"(version 1)(deny default)(allow mach-lookup (global-name-regex #\"^(com|org)[.](apple|x)[.]\"))",
	"(version 1)(deny default)(allow sysctl-read (sysctl-name \"kern.ostype\") (sysctl-name-prefix \"hw.\"))",
};

static const char *const files[] = { D, D "/a", D "/ab", D "/abb", D "/b", D "/dir", D "/dir/x.txt", D "/dir/y.dat", D "/dir/z.bin",
    D "/dir/aab", "/bin/ls", "/usr/lib", "/private/tmp" };
static const char *const fileops[] = { "file-read-data", "file-read-metadata", "file-write-data", "file-write-create", "file-write-unlink",
    "file-read-xattr", "process-exec", "process-fork", "file-ioctl" };
static const struct { const char *op, *name; int type, filter; } names[] = {
	{ "mach-lookup", "com.example.one", 2, SB_F_GLOBAL_NAME }, { "mach-lookup", "com.example.two", 2, SB_F_GLOBAL_NAME },
	{ "mach-lookup", "com.Example.Two", 2, SB_F_GLOBAL_NAME }, { "mach-lookup", "org.x.y", 2, SB_F_GLOBAL_NAME },
	{ "mach-lookup", "org.y", 2, SB_F_GLOBAL_NAME }, { "mach-lookup", "com.apple.foo.bar", 2, SB_F_GLOBAL_NAME },
	{ "mach-lookup", "com.apple.fo", 2, SB_F_GLOBAL_NAME }, { "mach-register", "loc", 3, SB_F_LOCAL_NAME },
	{ "mach-register", "local", 3, SB_F_LOCAL_NAME },
	{ "ipc-posix-shm-read-data", "apple.shm.x", 17, SB_F_IPC_NAME }, { "ipc-posix-shm-read-data", "abc.d", 17, SB_F_IPC_NAME },
	{ "ipc-posix-shm-read-data", "abcd", 17, SB_F_IPC_NAME },
};

static int checked, wrong;

static void
compare(int n, const struct prof *p, pid_t pid, const char *op, const char *value, int type, struct sb_request *r)
{
	struct sb_decision d;
	int kernel, engine;

	kernel = value != NULL ? sandbox_check(pid, op, type | NOREPORT, value) : sandbox_check(pid, op, NOREPORT);
	if (kernel < 0)
		return;
	kernel = kernel != 0;
	if (!sb_profile_eval(p->data, p->len, sb_op_number(op), r, &d)) {
		printf("FAIL profile %d: damaged (%s)\n", n, op);
		wrong++;
		return;
	}
	engine = (d.flags & SB_DENY) != 0;
	checked++;
	if (kernel != engine) {
		wrong++;
		printf("FAIL profile %d %s %s: kernel %s, engine %s (unknown filter %d)\n", n, op, value != NULL ? value : "-",
		    kernel ? "deny" : "allow", engine ? "deny" : "allow", d.unknown);
	}
}

static void
request(struct sb_request *r)
{
	memset(r, 0, sizeof(*r));
	r->sock_domain = r->sock_type = r->sock_protocol = -1;
}

int
main(void)
{
	struct sb_request r;
	struct stat sb;
	size_t i, j, n;
	FILE *f;

	mkdir(D, 0700);
	mkdir(D "/dir", 0700);
	for (i = 0; i < sizeof(files) / sizeof(files[0]); i++)
		if (strncmp(files[i], D "/", sizeof(D)) == 0 && stat(files[i], &sb) != 0 && (f = fopen(files[i], "w")) != NULL)
			fclose(f);
	for (n = 0; n < sizeof(profiles) / sizeof(profiles[0]); n++) {
		char *err = NULL, c;
		struct prof *p = sandbox_compile_string(profiles[n], NULL, &err);
		int go[2];
		pid_t pid;

		if (p == NULL) {
			printf("FAIL profile %zu does not compile: %s\n", n, err);
			wrong++;
			continue;
		}
		/* another macOS has other operations: darwinator takes the profiles of 26.7.2 (200 operations) */
		if (p->len < 16 || p->data[4] != SB_NOPS) {
			printf("sbdiff: SKIP, this macOS compiles profiles with %u operations, not %d\n", p->len < 16 ? 0 : p->data[4], SB_NOPS);
			return (0);
		}
		if (!sb_profile_valid(p->data, p->len)) {
			printf("FAIL profile %zu: the engine does not take it\n", n);
			wrong++;
			continue;
		}
		if (pipe(go) != 0 || (pid = fork()) < 0)
			return (2);
		if (pid == 0) {
			close(go[0]);
			if (sandbox_apply(p) != 0)
				_exit(1);
			(void)write(go[1], "x", 1);
			for (;;)
				pause();
		}
		close(go[1]);
		if (read(go[0], &c, 1) != 1) {
			printf("FAIL profile %zu: not applied\n", n);
			wrong++;
		} else {
			for (i = 0; i < sizeof(files) / sizeof(files[0]); i++)
				for (j = 0; j < sizeof(fileops) / sizeof(fileops[0]); j++) {
					request(&r);
					r.path = files[i];
					if (stat(files[i], &sb) == 0)
						r.vnode_type = S_ISDIR(sb.st_mode) ? 2 : 1;
					compare(n, p, pid, fileops[j], files[i], 1, &r);
				}
			for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
				request(&r);
				r.name = names[i].name;
				r.name_filter = names[i].filter;
				compare(n, p, pid, names[i].op, names[i].name, names[i].type, &r);
			}
		}
		close(go[0]);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
	}
	printf("sbdiff: %d answers compared, %d differ\n", checked, wrong);
	return (wrong != 0 || checked == 0);
}
