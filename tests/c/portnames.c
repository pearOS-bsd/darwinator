/* portnames: a task may hold far more than 1024 port names.  The table of names was 1024 entries per task, and when it was full a receive right or a port descriptor
 * of a message came out as MACH_PORT_DEAD: carender-stub could not map the memory entries of a commit after about nine openings of a Finder menu.  XNU has no such limit.
 * Rounds: allocate 5000 receive rights (all succeed, all names differ), mach_port_names lists them, a send right is added to each, everything is given back.  Prints "ok ..." per round; the exit status is the number of failures.
 * Build (libSystem.tbd = d/darwin/carender-stub/libSystem.tbd, any tbd with the mach_* symbols will do):
 *   cc --target=x86_64-apple-macosx12.0 -O1 -ffreestanding -fno-builtin -fno-stack-protector -c portnames.c -o portnames.o &&
 *   ld64.lld -arch x86_64 -platform_version macos 12.0 12.0 -e _main -o portnames portnames.o -L<dir of the tbd> -lSystem */
typedef unsigned int u32;
typedef unsigned long u64;
extern int mach_port_allocate(u32 task, u32 right, u32 *name);
extern int mach_port_insert_right(u32 task, u32 name, u32 poly, u32 how);
extern int mach_port_destroy(u32 task, u32 name);
extern int mach_port_names(u32 task, u32 **names, u32 *ncnt, u32 **types, u32 *tcnt);
extern int mach_vm_deallocate(u32 task, u64 addr, u64 size);
extern u32 mach_task_self_;
extern long write(int fd, const void *buf, unsigned long n);

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; write(1, s, n); }
static void num(u64 v) { char b[24]; int i = 23; b[i] = 0; do { b[--i] = '0' + v % 10; v /= 10; } while (v); out(b + i); }

#define N 5000
static u32 names[N];

int main(void)
{
	int fails = 0, i, r;
	u32 *nm = 0, *ty = 0, nc = 0, tc = 0, bad = 0, dup = 0;

	for (i = 0; i < N; i++)
		if (mach_port_allocate(mach_task_self_, 1, &names[i]) != 0) break;
	if (i == N) out("ok   5000 receive rights allocated\n"); else { out("FAIL allocation stopped at "); num(i); out("\n"); fails++; }
	for (r = 0; r < i; r++) { int k; for (k = r + 1; k < i && k < r + 3; k++) if (names[k] == names[r]) dup++; }
	if (dup == 0) out("ok   names differ\n"); else { out("FAIL equal names\n"); fails++; }
	if (mach_port_names(mach_task_self_, &nm, &nc, &ty, &tc) == 0 && nc >= (u32)i) { out("ok   mach_port_names lists "); num(nc); out("\n"); } else { out("FAIL mach_port_names "); num(nc); out("\n"); fails++; }
	if (nm) mach_vm_deallocate(mach_task_self_, (u64)(unsigned long)nm, (u64)nc * 4);
	if (ty) mach_vm_deallocate(mach_task_self_, (u64)(unsigned long)ty, (u64)tc * 4);
	for (r = 0; r < i; r++) if (mach_port_insert_right(mach_task_self_, names[r], names[r], 20) != 0) bad++;	/* a send right too */
	if (bad == 0) out("ok   a send right for each\n"); else { out("FAIL send rights: "); num(bad); out("\n"); fails++; }
	for (r = 0; r < i; r++) mach_port_destroy(mach_task_self_, names[r]);
	return fails;
}
