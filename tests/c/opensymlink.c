/* O_SYMLINK (0x200000) opens a symbolic link itself, any other file as without the flag; Foundation walks paths like this.  run.sh makes
 * /private/tmp/osl/file ("0123456789") and the link /private/tmp/osl/lnk -> file.  Freestanding, no libSystem; the exit status is the number of failures. */
#include "dsys.h"

#define	S(n, a, b, c)	dsys(n, (i64)(a), (i64)(b), (i64)(c), 0, 0, 0)
#define	SYS_open	5
#define	SYS_fcntl	92
#define	SYS_fstat64	339
#define	O_SYMLINK_	0x200000
#define	O_EVTONLY_	0x8000
#define	F_GETPATH_	50

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; S(SYS_write, 1, s, n); }
static int fails;
static void check(const char *name, int ok) { out(ok ? "ok   " : "FAIL "); out(name); out("\n"); fails += !ok; }
static int ends(const char *s, const char *e) { int a = 0, b = 0, i; while (s[a]) a++; while (e[b]) b++; if (a < b) return 0; for (i = 0; i < b; i++) if (s[a - b + i] != e[i]) return 0; return 1; }
/* st_mode of an open descriptor (struct stat64: a u16 at offset 4) */
static int mode_of(i64 fd) { static unsigned short st[96]; return S(SYS_fstat64, fd, st, 0) == 0 ? st[2] & 0170000 : -1; }

static int main_(void)
{
	static char path[1024], buf[16];
	i64 fd;

	fd = S(SYS_open, "/private/tmp/osl/lnk", O_SYMLINK_ | O_EVTONLY_, 0);
	check("O_SYMLINK opens a link", fd >= 0);
	check("fstat of it says link", mode_of(fd) == 0120000);
	check("F_GETPATH of it is the link", S(SYS_fcntl, fd, F_GETPATH_, path) == 0 && ends(path, "/osl/lnk"));
	S(SYS_close, fd, 0, 0);
	fd = S(SYS_open, "/private/tmp/osl/file", O_SYMLINK_, 0);
	check("O_SYMLINK on a file reads it", fd >= 0 && mode_of(fd) == 0100000 && S(SYS_read, fd, buf, 10) == 10);
	S(SYS_close, fd, 0, 0);
	fd = S(SYS_open, "/private/tmp/osl/lnk", 0, 0);
	check("without it the link is followed", fd >= 0 && mode_of(fd) == 0100000);
	return fails;
}

void cmain(void) { S(SYS_exit, main_(), 0, 0); }
#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
