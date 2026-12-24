/* nullport: mach_port_deallocate and mach_port_mod_refs (send, send-once) of MACH_PORT_NULL and MACH_PORT_DEAD succeed, as in XNU; a receive or dead-name right of them, and any right of a name
 * that does not exist, is KERN_INVALID_NAME (15).  securityd aborted on this (ServerChild deallocates a null port).  Expected lines measured on macOS 26.7.2.  Exit status = failures.
 * Build as portmany.c (libSystem.tbd of tests/c/mqfull-tbd). */
typedef unsigned int u32;
extern int mach_port_deallocate(u32 task, u32 name);
extern int mach_port_mod_refs(u32 task, u32 name, u32 right, int delta);
extern u32 mach_task_self_;
extern long write(int fd, const void *buf, unsigned long n);

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; write(1, s, n); }

int main(void)
{
	static const u32 name[] = { 0, ~0u, 0x12345 };
	static const char *label[] = { "null", "dead", "unknown" };
	/* deallocate, then mod_refs of the rights send 0, receive 1, send-once 2, dead name 4 */
	static const int want[3][5] = { { 0, 0, 15, 0, 15 }, { 0, 0, 15, 0, 15 }, { 15, 15, 15, 15, 15 } };
	static const u32 right[] = { 0, 1, 2, 4 };
	int i, j, fails = 0;

	for (i = 0; i < 3; i++) {
		int ok = mach_port_deallocate(mach_task_self_, name[i]) == want[i][0];

		for (j = 0; j < 4; j++)
			ok &= mach_port_mod_refs(mach_task_self_, name[i], right[j], -1) == want[i][j + 1];
		out(ok ? "ok nullport " : "FAIL nullport "); out(label[i]); out("\n");
		fails += !ok;
	}
	return fails;
}
