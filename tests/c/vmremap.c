/* vmremap: mach_vm_remap with copy == FALSE must map the SAME pages at the new address (a write through one address is seen through the other, in both directions), as XNU
 * does.  AttributeGraph (the graph of SwiftUI) grows its node table that way and goes on using pointers into the old region while a rule runs: a copy of the pages made the
 * flag "the rule has set its value" invisible to it ("attribute failed to set an initial value", the Finder aborted on one window open in two).  The 3rd case is the same call
 * with a bigger source (16 MB), which the old copying code refused.  Same output on the Mac and on pearOS: three lines "shared".
 * Build on a Mac: clang vmremap.c -o vmremap */
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <string.h>
static int one(mach_vm_size_t src_size, mach_vm_size_t dst_size, const char *name)
{
	mach_vm_address_t a = 0, b = 0, r;
	vm_prot_t cur, max;
	kern_return_t kr = mach_vm_allocate(mach_task_self(), &a, src_size, VM_FLAGS_ANYWHERE);
	kr = kr ? kr : mach_vm_allocate(mach_task_self(), &b, dst_size, VM_FLAGS_ANYWHERE);
	if (kr) { printf("vmremap %s: allocate kr %#x\n", name, kr); return 0; }
	memset((void *)a, 0x11, src_size);
	r = b;
	kr = mach_vm_remap(mach_task_self(), &r, src_size, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), a, FALSE, &cur, &max, VM_INHERIT_NONE);
	if (kr || r != b) { printf("vmremap %s: remap kr %#x\n", name, kr); return 0; }
	volatile unsigned char *p = (volatile unsigned char *)a, *q = (volatile unsigned char *)b;
	p[100] = 0x77; q[200] = 0x66; p[src_size - 1] = 0x55;			/* written after the remap, through the old and the new address */
	int ok = q[0] == 0x11 && q[100] == 0x77 && p[200] == 0x66 && q[src_size - 1] == 0x55;
	printf("vmremap %s: through the new address %#x %#x %#x, through the old %#x: %s\n", name, q[0], q[100], q[src_size - 1], p[200], ok ? "shared" : "NOT SHARED");
	return ok;
}
int main(void)
{
	int ok = one(1 << 20, 4 << 20, "1 MB into 4 MB");
	ok &= one(4 << 20, 16 << 20, "4 MB into 16 MB");
	ok &= one(16 << 20, 64 << 20, "16 MB into 64 MB");
	return ok ? 0 : 1;
}
