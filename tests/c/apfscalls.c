/*
 * apfscalls: the file calls of APFS (renameatx_np with RENAME_SWAP / RENAME_EXCL, clonefileat, fclonefileat, copyfile, exchangedata, searchfs,
 * fs_snapshot, openbyid_np, freadlink) with the errors of macOS 26.7.2.  It works in the current directory (a scratch directory "apfs.d"): run it
 * on each file system to be checked.  Where a volume does not say VOL_CAP_INT_CLONE the clone calls must answer ENOTSUP.  One source for both:
 *   on a Mac:        clang -o apfscalls tests/c/apfscalls.c && ./apfscalls
 *   on darwinator:   sh tests/build-c.sh apfscalls "" tests/c/apfscalls.c && ./apfscalls                  (no libSystem)
 * It exits with the number of failures.
 */
typedef unsigned long long u64_;
typedef long long i64_;

#ifdef __APPLE__
#include <errno.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static i64_ sc(int n, i64_ a, i64_ b, i64_ c, i64_ d, i64_ e, i64_ f)
{ errno = 0; int r = syscall(n, a, b, c, d, e, f); return r == -1 ? -(i64_)errno : r; }
static i64_ sc_fork(void) { return fork(); }
static void sc_wait(int *st) { wait(st); }
static void finish(int n) { _exit(n); }
#else
#include "dsys.h"
static i64_ sc(int n, i64_ a, i64_ b, i64_ c, i64_ d, i64_ e, i64_ f) { return dsys(n, a, b, c, d, e, f); }
static i64_ sc_fork(void) { return dsys(2, 0, 0, 0, 0, 0, 0); }
static void sc_wait(int *st) { dsys(7, -1, (i64)st, 0, 0, 0, 0); }
static void finish(int n) { dsys(SYS_exit, n, 0, 0, 0, 0, 0); }
__attribute__((used)) void *memcpy(void *d, const void *s, unsigned long n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
__attribute__((used)) void *memset(void *d, int c, unsigned long n) { char *a = d; while (n--) *a++ = (char)c; return d; }
#endif

#define	P(x)		((i64_)(long)(x))
#define	CWD		(-2)
#define	OPEN(p, f)	sc(5, P(p), f, 0644, 0, 0, 0)
#define	CLOSE(fd)	sc(6, fd, 0, 0, 0, 0, 0)
#define	UNLINK(p)	sc(10, P(p), 0, 0, 0, 0, 0)
#define	RMDIR(p)	sc(137, P(p), 0, 0, 0, 0, 0)
#define	MKDIR(p)	sc(136, P(p), 0755, 0, 0, 0, 0)
#define	CHDIR(p)	sc(12, P(p), 0, 0, 0, 0, 0)
#define	LINK(a, b)	sc(9, P(a), P(b), 0, 0, 0, 0)
#define	SYMLINK(a, b)	sc(57, P(a), P(b), 0, 0, 0, 0)
#define	READLINK(p, b, n)	sc(58, P(p), P(b), n, 0, 0, 0)
#define	CHMOD(p, m)	sc(15, P(p), m, 0, 0, 0, 0)
#define	CHFLAGS(p, f)	sc(34, P(p), f, 0, 0, 0, 0)
#define	UTIMES(p, t)	sc(138, P(p), P(t), 0, 0, 0, 0)
#define	STAT(p, s)	sc(338, P(p), P(s), 0, 0, 0, 0)
#define	LSTAT(p, s)	sc(340, P(p), P(s), 0, 0, 0, 0)
#define	SETXATTR(p, n, v, l)	sc(236, P(p), P(n), P(v), l, 0, 0)
#define	GETXATTR(p, n, v, l)	sc(234, P(p), P(n), P(v), l, 0, 0)
#define	RENAMEX(a, b, f)	sc(488, CWD, P(a), CWD, P(b), f, 0)
#define	CLONE(a, b, f)		sc(462, CWD, P(a), CWD, P(b), f, 0)
#define	FCLONE(fd, b, f)	sc(517, fd, CWD, P(b), f, 0, 0)

#define	E_PERM		1
#define	E_NOENT		2
#define	E_BADF		9
#define	E_FAULT		14
#define	E_EXIST		17
#define	E_XDEV		18
#define	E_ISDIR		21
#define	E_INVAL		22
#define	E_NOTSUP	45

#define	SWAP	2
#define	EXCL	4

struct st { int dev; unsigned short mode, nlink; u64_ ino; unsigned uid, gid; int rdev; i64_ at[2], mt[2], ct[2], bt[2]; i64_ size, blocks; int blksize; unsigned flags, gen; int spare; i64_ q[2]; };

static int failures;

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { sc(4, 1, P(s), slen(s), 0, 0, 0); }
static void
num(i64_ v)
{
	char b[24];
	int i = sizeof(b), neg = v < 0;
	u64_ u = neg ? -(u64_)v : (u64_)v;

	b[--i] = 0;
	do b[--i] = '0' + u % 10; while ((u /= 10) != 0);
	if (neg) b[--i] = '-';
	out(b + i);
}
static void
check(const char *what, i64_ got, i64_ want)
{
	if (got != want) failures++;
	out(got == want ? "ok " : "FAIL "); out(what);
	if (got != want) { out(": got "); num(got); out(", want "); num(want); }
	out("\n");
}

static void
make(const char *p, const char *text)
{
	int fd = OPEN(p, 0x601 /* O_WRONLY|O_CREAT|O_TRUNC */);
	sc(4, fd, P(text), slen(text), 0, 0, 0);
	CLOSE(fd);
}
/* the first character of a file, 0 if it cannot be read */
static int
first(const char *p)
{
	char c = 0;
	i64_ fd = OPEN(p, 0);

	if (fd < 0) return 0;
	if (sc(3, fd, P(&c), 1, 0, 0, 0) != 1) c = 0;
	CLOSE(fd);
	return c;
}
static u64_ ino(const char *p) { struct st s; return LSTAT(p, &s) == 0 ? s.ino : 0; }
static int exists(const char *p) { struct st s; return LSTAT(p, &s) == 0; }

/* VOL_CAP_INT_* of the volume of the current directory */
static unsigned
caps(void)
{
	struct { unsigned short count, reserved; unsigned common, vol, dir, file, fork; } al = { 5, 0, 0, 0x80000000u | 0x00020000u, 0, 0, 0 };
	struct { unsigned len; unsigned cap[4], valid[4]; } v;

	return sc(220, P("."), P(&al), P(&v), sizeof(v), 0, 0) == 0 ? v.cap[1] : 0;
}

static void
dir_swaps(u64_ ia)
{
	u64_ id = ino("D"), ie = ino("E");

	check("SWAP a file and a directory", RENAMEX("a", "D", SWAP), 0);
	check("SWAP exchanged file and directory", ino("a") == id && ino("D") == ia && first("a/in") == 'x' && first("D") == 'A', 1);
	check("SWAP back", RENAMEX("a", "D", SWAP), 0);
	check("SWAP two directories", RENAMEX("D", "E", SWAP), 0);
	check("SWAP exchanged the directories", ino("D") == ie && ino("E") == id && first("E/in") == 'x', 1);
	check("SWAP back", RENAMEX("D", "E", SWAP), 0);
}

/* directories in different parents: ".." and the link counts must follow */
static void
parent_swaps(void)
{
	MKDIR("p"); MKDIR("q"); MKDIR("p/x"); MKDIR("p/x/deep"); make("p/x/f", "X"); make("q/y", "Y");
	struct st s;
	STAT("p", &s); int pn = s.nlink; STAT("q", &s); int qn = s.nlink;
	u64_ ip = ino("p"), iq = ino("q");

	check("SWAP a directory and a file of two directories", RENAMEX("p/x", "q/y", SWAP), 0);
	check("SWAP moved both", first("p/x") == 'Y' && first("q/y/f") == 'X', 1);
	check("\"..\" of the moved directory", ino("q/y/..") == iq && ino("q/y/deep/../..") == iq, 1);
	STAT("p", &s); int pn2 = s.nlink; STAT("q", &s); int qn2 = s.nlink;
	/* (APFS counts every entry of a directory in nlink, UFS, ZFS and tmpfs the subdirectories) */
#ifdef __APPLE__
	check("nlink of the two parents", pn2 == pn && qn2 == qn, 1);
#else
	check("nlink of the two parents", pn2 == pn - 1 && qn2 == qn + 1, 1);
#endif
	check("SWAP back", RENAMEX("q/y", "p/x", SWAP), 0);
	check("\"..\" is back", ino("p/x/..") == ip, 1);
	MKDIR("q/z");
	check("SWAP two directories of two directories", RENAMEX("p/x", "q/z", SWAP), 0);
	check("\"..\" of both", ino("q/z/..") == iq && ino("p/x/..") == ip && first("q/z/f") == 'X', 1);
	check("SWAP back", RENAMEX("p/x", "q/z", SWAP), 0);
}

static void
rename_tests(unsigned cap)
{
	make("a", "A"); make("b", "B"); make("a3", "3"); MKDIR("D"); MKDIR("D/s"); MKDIR("E"); make("D/in", "x"); LINK("a", "a2"); SYMLINK("a", "l");

	if ((cap & 0xc0000) == 0) {	/* a kernel or a file system without the flags */
		check("SWAP on a volume without VOL_CAP_INT_RENAME_SWAP", RENAMEX("a", "b", SWAP), -E_NOTSUP);
		check("EXCL on a volume without VOL_CAP_INT_RENAME_EXCL", RENAMEX("a", "z", EXCL), -E_NOTSUP);
		return;
	}

	check("renamex flags SWAP|EXCL", RENAMEX("a", "b", SWAP | EXCL), -E_INVAL);
	check("renamex unknown flag 8", RENAMEX("a", "b", 8), -E_INVAL);
	check("renamex unknown flag 0x100", RENAMEX("a", "b", 0x100), -E_INVAL);
	check("renamex bad pointer", sc(488, CWD, 1, CWD, P("b"), EXCL, 0), -E_FAULT);
	check("renamex bad descriptor", sc(488, 99, P("a"), 99, P("b"), EXCL, 0), -E_BADF);
	check("renamex flags SECLUDE (1) on a new name", RENAMEX("a3", "a4", 1), 0);
	check("rename back", RENAMEX("a4", "a3", 0x10 /* NOFOLLOW_ANY */), 0);

	check("EXCL onto an existing name", RENAMEX("a", "b", EXCL), -E_EXIST);
	check("EXCL left both alone", first("a") * 256 + first("b"), 'A' * 256 + 'B');
	check("EXCL onto a hard link of the source", RENAMEX("a", "a2", EXCL), -E_EXIST);
	check("EXCL to a new name", RENAMEX("a3", "c", EXCL), 0);
	check("EXCL moved it", !exists("a3") && first("c") == '3', 1);
	check("EXCL of a missing file", RENAMEX("nonex", "b2", EXCL), -E_NOENT);
	check("EXCL of a directory onto a directory", RENAMEX("D", "E", EXCL), -E_EXIST);
	check("EXCL of a directory to a new name", RENAMEX("D", "D2", EXCL), 0);
	check("and back", RENAMEX("D2", "D", EXCL), 0);

	check("SWAP with a missing target", RENAMEX("a", "nonex", SWAP), -E_NOENT);
	check("SWAP with a missing source", RENAMEX("nonex", "a", SWAP), -E_NOENT);
	check("SWAP a file with itself", RENAMEX("b", "b", SWAP), 0);
	check("SWAP two hard links", RENAMEX("a", "a2", SWAP), 0);
	u64_ ia = ino("a"), ib = ino("b");

	check("SWAP two files", RENAMEX("a", "b", SWAP), 0);
	check("SWAP exchanged the files", ino("a") == ib && ino("b") == ia && first("a") == 'B' && first("b") == 'A', 1);
	check("SWAP keeps the other hard link", ino("a2") == ia && first("a2") == 'A', 1);
	check("SWAP back", RENAMEX("a", "b", SWAP), 0);
	/* UFS with soft updates exchanges files only: the volume does not claim RENAME_SWAP and directories are ENOTSUP */
	if ((cap & 0x40000) == 0) {
		check("SWAP of a file and a directory without the capability", RENAMEX("a", "D", SWAP), -E_NOTSUP);
		check("SWAP of two directories without the capability", RENAMEX("D", "E", SWAP), -E_NOTSUP);
	} else {
		dir_swaps(ia);
	}
	check("SWAP a symbolic link", RENAMEX("l", "b", SWAP), 0);
	{
		char buf[8] = { 0 };

		check("SWAP moved the link", READLINK("b", buf, 7) == 1 && buf[0] == 'a' && first("l") == 'B', 1);
	}
	check("SWAP back", RENAMEX("l", "b", SWAP), 0);

	if ((cap & 0x40000) != 0)
		parent_swaps();
	check("SWAP a directory with its own entry", RENAMEX("D", "D/s", SWAP), -E_INVAL);
	check("SWAP an entry with its own directory", RENAMEX("D/s", "D", SWAP), -E_INVAL);
	if ((cap & 0x40000) != 0) {	/* the tree of parent_swaps */
		check("SWAP a directory with something far below", RENAMEX("p", "p/x/deep", SWAP), -E_INVAL);
		check("SWAP something far below with a directory", RENAMEX("p/x/deep", "p", SWAP), -E_INVAL);
	}
	check("SWAP with another volume", RENAMEX("a", "/dev/null", SWAP), -E_XDEV);
	check("SWAP \".\"", RENAMEX(".", "D", SWAP), -E_INVAL);

	/* atomicity: one process swaps all the time, the other must always find both names, each with one of the two files */
	{
		int st = 0, bad = 0;
		i64_ child = sc_fork();

		if (child == 0) {
			for (int i = 0; i < 3000; i++)
				if (RENAMEX("a", "b", SWAP) != 0) finish(1);
			finish(0);
		}
		for (int i = 0; i < 3000; i++) {
			struct st x;

			if (STAT("a", &x) != 0 || (x.ino != ia && x.ino != ib)) bad++;
			if (STAT("b", &x) != 0 || (x.ino != ia && x.ino != ib)) bad++;
		}
		sc_wait(&st);
		check("SWAP is atomic: 3000 swaps done", st, 0);
		check("SWAP is atomic: no name was ever missing", bad, 0);
	}
}

static void
excl_race(void)
{
	/* two processes, one target name: every round exactly one of them gets it */
	int wrong = 0;

	make("r1", "1"); make("r2", "2");
	for (int i = 0; i < 400; i++) {
		int st = 0;
		i64_ child = sc_fork(), r;

		if (child == 0) finish(RENAMEX("r2", "t", EXCL) == 0 ? 0 : 1);
		r = RENAMEX("r1", "t", EXCL);
		sc_wait(&st);
		if ((r == 0) + (st == 0) != 1) wrong++;
		if (r == 0) { if (first("t") != '1' || first("r2") != '2') wrong++; RENAMEX("t", "r1", 0); }
		else { if (r != -E_EXIST || first("t") != '2' || first("r1") != '1') wrong++; RENAMEX("t", "r2", 0); }
	}
	check("EXCL race: one winner every time", wrong, 0);
}

static void
clone_tests(unsigned cap)
{
	make("src", "S");

	check("clonefileat unknown flag 0x100", CLONE("src", "z", 0x100), -E_INVAL);
	check("clonefileat unknown flag 0x80", CLONE("src", "z", 0x80), -E_INVAL);
	check("clonefileat missing source", CLONE("nonex", "z", 0), -E_NOENT);
	check("clonefileat existing target", CLONE("src", "b", 0), -E_EXIST);
	check("clonefileat onto a symbolic link", CLONE("src", "l", 0), -E_EXIST);
	check("clonefileat missing directory", CLONE("src", "nodir/z", 0), -E_NOENT);
	check("clonefileat to another volume", CLONE("src", "/dev/z", 0), -E_XDEV);
	check("fclonefileat bad descriptor", FCLONE(99, "z", 0), -E_BADF);
	{
		i64_ fd = OPEN("src", 1 /* O_WRONLY */);

		check("fclonefileat write-only descriptor", FCLONE(fd, "z", 0), -E_BADF);
		CLOSE(fd);
		fd = sc(97 /* socket */, 1, 1, 0, 0, 0, 0);
		check("fclonefileat of a socket", FCLONE(fd, "z", 0), -E_NOTSUP);
		CLOSE(fd);
	}
	if ((cap & 0x10000) == 0) {
		check("clonefileat on a volume without VOL_CAP_INT_CLONE", CLONE("src", "z", 0), -E_NOTSUP);
		i64_ fd = OPEN("src", 0);

		check("fclonefileat on a volume without VOL_CAP_INT_CLONE", FCLONE(fd, "z", 0), -E_NOTSUP);
		CLOSE(fd);
		check("and nothing was made", exists("z"), 0);
		return;
	}
	i64_ tv[4] = { 1000, 0, 2000, 0 };
	struct st a, c;

	check("setxattr on the source", SETXATTR("src", "test.k", "v", 1), 0);
	CHMOD("src", 04751);
	UTIMES("src", tv);
	CHFLAGS("src", 0x8000 /* UF_HIDDEN */);
	check("clonefileat", CLONE("src", "cl", 0), 0);
	STAT("src", &a); STAT("cl", &c);
	check("clone has the data", first("cl"), 'S');
	check("clone is another file", a.ino != c.ino && c.nlink == 1, 1);
	check("clone mode without set-user-ID", c.mode & 07777, 0751);
	check("clone owner", c.uid == a.uid, 1);
	check("clone modification time", c.mt[0], 2000);
	check("clone access time", c.at[0], 1000);
	check("clone birth time", c.bt[0], a.bt[0]);
	check("clone flags", c.flags & 0x8000, 0x8000);
	{
		char v[4] = { 0 };

		check("clone extended attribute", GETXATTR("cl", "test.k", v, 4) == 1 && v[0] == 'v', 1);
	}
	make("cl", "T");
	check("writing the clone leaves the source", first("src"), 'S');
	check("clonefileat of a link follows it", CLONE("l", "lf", 0), 0);
	check("followed", LSTAT("lf", &c) == 0 && (c.mode & 0170000) == 0100000, 1);
	check("clonefileat of a link with CLONE_NOFOLLOW", CLONE("l", "ln", 1), 0);
	check("not followed", LSTAT("ln", &c) == 0 && (c.mode & 0170000) == 0120000, 1);
	{
		i64_ fd = OPEN("src", 0);

		check("fclonefileat", FCLONE(fd, "fc", 0), 0);
		CLOSE(fd);
		check("fclonefileat data", first("fc"), 'S');
	}
	CHFLAGS("src", 0); CHFLAGS("cl", 0); CHFLAGS("lf", 0); CHFLAGS("fc", 0);
}

static void
other_tests(void)
{
	char buf[64];
	i64_ fd;

	make("x", "x"); make("y", "y");
	check("exchangedata (APFS has none)", sc(223, P("x"), P("y"), 0, 0, 0, 0), -E_NOTSUP);
	check("exchangedata missing file", sc(223, P("nonex"), P("y"), 0, 0, 0, 0), -E_NOENT);
	check("exchangedata same file", sc(223, P("x"), P("x"), 0, 0, 0, 0), -E_INVAL);
	check("searchfs without parameters", sc(225, P("."), 0, 0, 0, 0, 0), -E_FAULT);
	check("copyfile (APFS has none)", sc(227, P("x"), P("cf"), 0644, 0, 0, 0), -E_NOTSUP);
	check("copyfile existing target", sc(227, P("x"), P("y"), 0644, 0, 0, 0), -E_EXIST);
	check("copyfile missing source", sc(227, P("nonex"), P("cf"), 0644, 0, 0, 0), -E_NOENT);
	check("copyfile unknown flag", sc(227, P("x"), P("cf"), 0644, 0x100, 0, 0), -E_INVAL);
	check("copyfile overwrite", sc(227, P("x"), P("y"), 0644, 1, 0, 0), -E_NOTSUP);

	SYMLINK("abcdefgh", "l8");
	fd = OPEN("l8", 0x200000 /* O_SYMLINK */);
	check("open O_SYMLINK", fd >= 0, 1);
	for (int i = 0; i < 64; i++) buf[i] = 0;
	check("freadlink", sc(551, fd, P(buf), sizeof(buf), 0, 0, 0), 8);
	check("freadlink text", buf[0] == 'a' && buf[7] == 'h' && buf[8] == 0, 1);
	check("freadlink short buffer", sc(551, fd, P(buf), 3, 0, 0, 0), 3);
	check("freadlink size 0", sc(551, fd, P(buf), 0, 0, 0, 0), 0);
	check("freadlink bad pointer", sc(551, fd, 1, 8, 0, 0, 0), -E_FAULT);
	CLOSE(fd);
	fd = OPEN("x", 0);
	check("freadlink of a file", sc(551, fd, P(buf), sizeof(buf), 0, 0, 0), -E_INVAL);
	CLOSE(fd);
	check("freadlink bad descriptor", sc(551, 99, P(buf), 8, 0, 0, 0), -E_BADF);

	/* entitlements: a program without them gets EPERM, root too */
	{
		struct st s;
		unsigned fsid[2] = { 0, 0 }, obj[2];

		STAT("x", &s);
		fsid[0] = (unsigned)s.dev; obj[0] = (unsigned)s.ino; obj[1] = 0;
		check("openbyid_np without the entitlement", sc(479, P(fsid), P(obj), 0, 0, 0, 0), -E_PERM);
	}
	fd = OPEN(".", 0);
	check("fs_snapshot create without the entitlement", sc(518, 1, fd, P("s"), 0, 0, 0), -E_PERM);
	check("fs_snapshot without the entitlement, bad descriptor", sc(518, 1, 99, P("s"), 0, 0, 0), -E_PERM);
	CLOSE(fd);
}

/* remove what the tests made */
static void
clean(void)
{
	static const char *const files[] = { "a", "a2", "a3", "a4", "b", "c", "l", "D/in", "src", "cl", "lf", "ln", "fc", "z", "x", "y", "cf", "l8", "r1", "r2", "t", "p/x/f", "q/y" };
	static const char *const dirs[] = { "D/s", "D", "E", "p/x/deep", "p/x", "q/z", "p", "q" };

	for (unsigned i = 0; i < sizeof(files) / sizeof(files[0]); i++) { CHFLAGS(files[i], 0); UNLINK(files[i]); }
	for (unsigned i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) RMDIR(dirs[i]);
}

static int
run(void)
{
	MKDIR("apfs.d");
	if (CHDIR("apfs.d") != 0) { out("FAIL no scratch directory\n"); return 1; }
	clean();
	unsigned cap = caps();

	out("# volume: RENAME_SWAP "); num((cap & 0x40000) != 0); out(", RENAME_EXCL "); num((cap & 0x80000) != 0); out(", CLONE "); num((cap & 0x10000) != 0); out("\n");
	rename_tests(cap);
	if ((cap & 0x80000) != 0) excl_race();
	clone_tests(cap);
	other_tests();
	clean();
	CHDIR("..");
	check("the scratch directory is empty again", RMDIR("apfs.d"), 0);
	return failures;
}

#ifdef __APPLE__
int main(void) { return run(); }
#else
__attribute__((used)) static void start_c(void) { finish(run()); }
#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall start_c\n\tud2\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl start_c\n\tbrk #1\n");
#endif
#endif
