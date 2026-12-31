/*
 * sbxext: sandbox_extension_issue_file as macOS 26.7.2 answers it (libsystem_sandbox: __mac_syscall("Sandbox", 5, args)).  A file that exists: the field before the device is 01.  A name that does not exist
 * in a directory that does (the Save panel): a token with 00, the path lower case with the name.  A missing directory: ENOENT.  The exit status is the number of failures.
 */
#include "dsys.h"

#define	SYS_mac_syscall	381

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { dsys(SYS_write, 1, (i64)s, (i64)slen(s), 0, 0, 0); }
static int has(const char *a, const char *b)
{
	for (; *a; a++) { u64 k = 0; while (b[k] && a[k] == b[k]) k++; if (!b[k]) return 1; }
	return 0;
}
static int bad;
static void check(const char *what, int ok)
{
	if (!ok) bad++;
	out(ok ? "ok   " : "FAIL "); out(what); out("\n");
}

static char tok[0x4000];
static i64 issue(const char *path)
{
	static u64 a[7];
	tok[0] = 0;
	a[0] = (u64)"com.apple.app-sandbox.read-write"; a[1] = 0; a[2] = (u64)path; a[3] = 0; a[4] = (u64)tok; a[5] = 0; a[6] = 0;
	return dsys(SYS_mac_syscall, (i64)"Sandbox", 5, (i64)a, 0, 0, 0);
}

void cmain(void)
{
	check("an existing directory: a token with 01", issue("/usr") == 0 && has(tok, ";com.apple.app-sandbox.read-write;01;") && has(tok, ";01;/usr"));
	check("a name that does not exist: a token with 00 and the name in lower case", issue("/usr/SbxExt-Missing.txt") == 0 && has(tok, ";com.apple.app-sandbox.read-write;00;") && has(tok, ";01;/usr/sbxext-missing.txt"));
	check("a missing directory: an error", issue("/usr/sbxext-no/such") != 0);
	dsys(SYS_exit, bad, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
