/* The audit session as a Mac program sees it: getaudit_addr (357), getauid (353) and auditon (351) A_GETSINFO_ADDR, what Apple's authd uses to find the owner of a session.  As root (the session of the daemons):
 * asid 100000 and no owner (auid -1); auditon answers the owner of any session id: asid 100000 + uid -> uid (a Mac's ssh session: auid 501, asid 101064), 100000 -> -1; other commands succeed with the session id.  Exit status = failures. */
#include "dsys.h"

static int strlen_(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void say(const char *s) { dsys(SYS_write, 1, (i64)s, strlen_(s), 0, 0, 0); }
static int failed;
static void check(int ok, const char *what) { say(ok ? "ok " : "FAIL "); say(what); say("\n"); if (!ok) failed++; }

int run(void)
{
	unsigned ai[12];
	unsigned auid = 0;
	int i;
	unsigned uid = (unsigned)dsys(24, 0, 0, 0, 0, 0, 0);			/* getuid: root in CI, the expectations hold for any user */
	unsigned owner = uid ? uid : 0xffffffffu;

	for (i = 0; i < 12; i++) ai[i] = 0xaaaaaaaau;
	check(dsys(357, (i64)ai, sizeof ai, 0, 0, 0, 0) == 0, "getaudit_addr");
	check(ai[9] == 100000 + uid, "getaudit_addr: asid is 100000 + uid");
	check(ai[0] == owner, "getaudit_addr: the owner is the user (none for root)");
	check(ai[10] == (uid ? 0x30u : 0x1u) && ai[11] == 0, "getaudit_addr: ai_flags (graphic access and tty for a user, is-root for root)");
	check(dsys(353, (i64)&auid, 0, 0, 0, 0, 0) == 0 && auid == owner, "getauid is the owner of the session");
	for (i = 0; i < 12; i++) ai[i] = 0;
	ai[9] = 101064;
	check(dsys(351, 32, (i64)ai, sizeof ai, 0, 0, 0) == 0, "auditon(A_GETSINFO_ADDR)");
	check(ai[0] == 1064 && ai[9] == 101064, "the owner of session 101064 is uid 1064");
	check(ai[10] == 0x30u, "a user session has graphic access");
	ai[9] = 100000;
	check(dsys(351, 32, (i64)ai, sizeof ai, 0, 0, 0) == 0 && ai[0] == 0xffffffffu, "the session 100000 has no owner");
	check(dsys(351, 32, (i64)ai, 8, 0, 0, 0) == -84, "a short buffer is EOVERFLOW");
	check(dsys(351, 1, (i64)ai, sizeof ai, 0, 0, 0) == (i64)(100000 + uid), "another auditon command answers the session id (as audit_session_join did)");
	check(dsys(429, 0, 0, 0, 0, 0, 0) == (i64)(100000 + uid), "audit_session_join (429) answers the session id");
	return failed;
}

__attribute__((force_align_arg_pointer)) void _start(void)
{
	dsys(SYS_exit, run(), 0, 0, 0, 0, 0);
	for (;;) {}
}
