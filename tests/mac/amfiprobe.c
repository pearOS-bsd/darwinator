/* amfiprobe: what the kernel's AMFI answers to dyld's question amfi_check_dyld_policy_self (__mac_syscall("AMFI", 90, {in, &out})) */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
extern int __mac_syscall(const char *pol, int call, void *arg);
int main(int argc, char **argv) {
	for (int in = 0; in < 8; in += 2) {
		struct { uint64_t in; uint64_t *out; } a;
		uint64_t out = 0xaaaaaaaaaaaaaaaaULL;
		a.in = in; a.out = &out;
		int rc = __mac_syscall("AMFI", 90, &a);
		printf("in=%d rc=%d out=%#llx\n", in, rc, (unsigned long long)out);
	}
	return 0;
}
