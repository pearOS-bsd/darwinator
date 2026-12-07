/* vmremap: mach_vm_remap with copy == FALSE must map the SAME pages at the new address (a write through one address is seen through the other, in both directions), as XNU does.
 * AttributeGraph (the graph of SwiftUI) grows its node table that way and goes on using pointers into the old region while a rule runs: a copy of the pages made the flag "the rule
 * has set its value" invisible to it ("attribute failed to set an initial value": the glass Finder aborted on its second window).  The cases: 1 MB into 4 MB, 4 MB into 16 MB, 16 MB
 * into 64 MB (the copying code refused more than 4 MB), the chain 1 MB -> 4 MB -> 16 MB (the second source is made of two entries), and a source that madvise(MADV_FREE_REUSABLE /
 * MADV_FREE_REUSE) went over in pieces of 32 KB with gaps, as AttributeGraph does (the FreeBSD NOCORE that these numbers were made a map entry of 32 KB each).
 * Exit 0 and five lines "shared" when all agree.  Same output on a Mac (build there: clang vmremap.c -o vmremap). */
typedef unsigned int u32; typedef unsigned long long u64; typedef unsigned char u8;
extern u32 mach_task_self_;
extern int mach_vm_allocate(u32, u64 *, u64, int);
extern int mach_vm_remap(u32, u64 *, u64, u64, int, u32, u64, int, int *, int *, int);
extern int madvise(void *, unsigned long, int);
extern void *memset(void *, int, unsigned long);
extern int printf(const char *, ...);
#define ANYWHERE 1
#define OVERWRITE 0x4000
#define MB (1ULL << 20)
static int remap(u64 *dst, u64 size, u64 src)
{
	int cur, max;
	return mach_vm_remap(mach_task_self_, dst, size, 0, OVERWRITE, mach_task_self_, src, 0, &cur, &max, 2);
}
static int one(u64 src_size, u64 dst_size, const char *name, int advise)
{
	u64 a = 0, b = 0, r;
	int kr = mach_vm_allocate(mach_task_self_, &a, src_size, ANYWHERE);
	kr = kr ? kr : mach_vm_allocate(mach_task_self_, &b, dst_size, ANYWHERE);
	if (kr) { printf("vmremap %s: allocate kr %#x\n", name, kr); return 0; }
	memset((void *)a, 0x11, src_size);
	if (advise) { u64 o; for (o = 0; o + 0x8000 <= src_size; o += 0x10000) { madvise((void *)(a + o), 0x8000, 7); madvise((void *)(a + o), 0x8000, 8); }	/* every other 32 KB piece */ }
	r = b;
	kr = remap(&r, src_size, a);
	if (kr || r != b) { printf("vmremap %s: remap kr %#x\n", name, kr); return 0; }
	volatile u8 *p = (volatile u8 *)a, *q = (volatile u8 *)b;
	p[100] = 0x77; q[200] = 0x66; p[src_size - 1] = 0x55;			/* written after the remap, through the old and the new address */
	int ok = q[0] == 0x11 && q[100] == 0x77 && p[200] == 0x66 && q[src_size - 1] == 0x55;
	printf("vmremap %s: through the new address %#x %#x %#x, through the old %#x: %s\n", name, q[0], q[100], q[src_size - 1], p[200], ok ? "shared" : "NOT SHARED");
	return ok;
}
static int chain(void)
{
	u64 r1 = 0, r2 = 0, r3 = 0, t;
	int kr = mach_vm_allocate(mach_task_self_, &r1, MB, ANYWHERE);
	kr = kr ? kr : mach_vm_allocate(mach_task_self_, &r2, 4 * MB, ANYWHERE);
	kr = kr ? kr : mach_vm_allocate(mach_task_self_, &r3, 16 * MB, ANYWHERE);
	if (kr) { printf("vmremap chain: allocate kr %#x\n", kr); return 0; }
	memset((void *)r1, 0x11, MB);
	t = r2; kr = remap(&t, MB, r1);
	((volatile u8 *)r2)[3 * MB] = 0x22;					/* the new part of the second region */
	t = r3; kr = kr ? kr : remap(&t, 4 * MB, r2);
	if (kr) { printf("vmremap chain: remap kr %#x\n", kr); return 0; }
	volatile u8 *a = (volatile u8 *)r1, *b = (volatile u8 *)r2, *c = (volatile u8 *)r3;
	a[10] = 0x31; b[MB + 20] = 0x32; c[30] = 0x33; c[3 * MB] = 0x34;
	int ok = c[0] == 0x11 && c[3 * MB] == 0x34 && b[3 * MB] == 0x34 && c[10] == 0x31 && a[30] == 0x33 && b[30] == 0x33 && c[MB + 20] == 0x32;
	printf("vmremap chain (1 MB -> 4 MB -> 16 MB): old, middle and new address agree: %s\n", ok ? "shared" : "NOT SHARED");
	return ok;
}
int main(void)
{
	int ok = one(MB, 4 * MB, "1 MB into 4 MB", 0);
	ok &= one(4 * MB, 16 * MB, "4 MB into 16 MB", 0);
	ok &= one(16 * MB, 64 * MB, "16 MB into 64 MB", 0);
	ok &= chain();
	ok &= one(MB, 4 * MB, "1 MB advised in every other 32 KB piece, into 4 MB", 1);
	return ok ? 0 : 1;
}
