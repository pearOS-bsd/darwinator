/* The arm64 thread state flavors.  The same program runs on an Apple silicon Mac and on darwinator:
 *   clang -O1 -o thrstate_arm64 thrstate_arm64.c && ./thrstate_arm64
 * "ok"/"FAIL" lines are the checks; "info" lines print what the system answers (compare with macOS by diff). */
#include <mach/mach.h>
#include <mach/thread_status.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int fails;
#define	CHECK(c, what) do { if (c) printf("ok   %s\n", what); else { printf("FAIL %s (line %d)\n", what, __LINE__); fails++; } } while (0)

static volatile uint64_t in_loop;

/* spins until another thread writes x19; returns v9's low half */
static void *
spin(void *a)
{
	uint64_t r;

	__asm__ volatile(
	    "mov x19, #0\n"
	    "movi v9.16b, #7\n"
	    "mov x9, #1\n"
	    "str x9, [%1]\n"
	    "1: cbz x19, 1b\n"
	    "fmov %0, d9\n"
	    : "=r" (r) : "r" (&in_loop) : "x9", "x19", "v9", "memory");
	(void)a;
	return (void *)(uintptr_t)r;
}

static kern_return_t
get(thread_t t, int flavor, void *state, unsigned cnt, unsigned *out)
{
	mach_msg_type_number_t n = cnt;
	kern_return_t kr = thread_get_state(t, flavor, (thread_state_t)state, &n);

	if (out != NULL)
		*out = kr == KERN_SUCCESS ? n : 0;
	return kr;
}

int
main(void)
{
	static const int lists[] = { 0, 128, 131 };
	arm_thread_state64_t ts;
	arm_unified_thread_state_t us;
	arm_neon_state64_t neon;
	arm_exception_state64_t es;
	arm_debug_state64_t ds, ds2;
	uint32_t w[200];
	unsigned n, i, k;
	pthread_t th;
	thread_t t;
	void *ret;
	kern_return_t kr;

	setvbuf(stdout, NULL, _IONBF, 0);
	pthread_create(&th, NULL, spin, NULL);
	while (!in_loop)
		usleep(1000);
	t = pthread_mach_thread_np(th);
	CHECK(thread_suspend(t) == KERN_SUCCESS, "suspend a spinning thread");

	for (k = 0; k < 3; k++) {
		memset(w, 0, sizeof(w));
		kr = get(t, lists[k], w, 10, &n);
		printf("info flavor list %d: %#x:", lists[k], kr);
		for (i = 0; i < n; i++)
			printf(" %u", w[i]);
		printf("\n");
	}

	kr = get(t, ARM_THREAD_STATE64, &ts, ARM_THREAD_STATE64_COUNT, &n);
	CHECK(kr == KERN_SUCCESS && n == ARM_THREAD_STATE64_COUNT, "get the thread state");
	printf("info x19 %llu, flags %#x\n", ts.__x[19], ((uint32_t *)&ts)[67]);
	CHECK(get(t, ARM_THREAD_STATE64, &ts, ARM_THREAD_STATE64_COUNT - 1, NULL) == KERN_INVALID_ARGUMENT, "a short count is refused");
	memset(&us, 0, sizeof(us));
	kr = get(t, ARM_THREAD_STATE, &us, ARM_UNIFIED_THREAD_STATE_COUNT, &n);
	CHECK(kr == KERN_SUCCESS && n == ARM_UNIFIED_THREAD_STATE_COUNT && us.ash.flavor == ARM_THREAD_STATE64 &&
	    us.ash.count == ARM_THREAD_STATE64_COUNT, "the unified flavor");

	kr = get(t, ARM_NEON_STATE64, &neon, ARM_NEON_STATE64_COUNT, &n);
	CHECK(kr == KERN_SUCCESS && n == ARM_NEON_STATE64_COUNT && (uint8_t)neon.__v[9] == 7, "get the NEON state");
	neon.__v[9] = 0x1122334455667788ULL;
	CHECK(thread_set_state(t, ARM_NEON_STATE64, (thread_state_t)&neon, ARM_NEON_STATE64_COUNT) == KERN_SUCCESS, "set the NEON state");

	memset(&es, 0xff, sizeof(es));
	kr = get(t, ARM_EXCEPTION_STATE64, &es, ARM_EXCEPTION_STATE64_COUNT, &n);
	CHECK(kr == KERN_SUCCESS && n == ARM_EXCEPTION_STATE64_COUNT, "get the exception state");
	printf("info exception %u\n", es.__exception);
	printf("info set exception state: %#x\n", thread_set_state(t, ARM_EXCEPTION_STATE64, (thread_state_t)&es, ARM_EXCEPTION_STATE64_COUNT));

	memset(&ds, 0xff, sizeof(ds));
	kr = get(t, ARM_DEBUG_STATE64, &ds, ARM_DEBUG_STATE64_COUNT, &n);
	CHECK(kr == KERN_SUCCESS && n == ARM_DEBUG_STATE64_COUNT && ds.__bcr[0] == 0 && ds.__wcr[0] == 0, "no debug registers set");
	ds.__wvr[0] = (uintptr_t)&in_loop;
	ds.__wcr[0] = 0x1ff5;		/* enabled, user, load and store, eight bytes */
	kr = thread_set_state(t, ARM_DEBUG_STATE64, (thread_state_t)&ds, ARM_DEBUG_STATE64_COUNT);
	printf("info set a watchpoint: %#x\n", kr);
	memset(&ds2, 0, sizeof(ds2));
	get(t, ARM_DEBUG_STATE64, &ds2, ARM_DEBUG_STATE64_COUNT, NULL);
	printf("info watchpoint read back: wvr %s, wcr %#llx, mdscr %#llx\n", ds2.__wvr[0] == ds.__wvr[0] ? "same" : "other", ds2.__wcr[0], ds2.__mdscr_el1);
	ds.__wcr[0] = 0x00100000;	/* linked */
	printf("info a linked watchpoint: %#x\n", thread_set_state(t, ARM_DEBUG_STATE64, (thread_state_t)&ds, ARM_DEBUG_STATE64_COUNT));
	memset(&ds, 0, sizeof(ds));
	CHECK(thread_set_state(t, ARM_DEBUG_STATE64, (thread_state_t)&ds, ARM_DEBUG_STATE64_COUNT) == KERN_SUCCESS, "clear the debug registers");

	ts.__x[19] = 1;
	CHECK(thread_set_state(t, ARM_THREAD_STATE64, (thread_state_t)&ts, ARM_THREAD_STATE64_COUNT) == KERN_SUCCESS, "set the thread state");
	CHECK(thread_resume(t) == KERN_SUCCESS, "resume");
	pthread_join(th, &ret);
	CHECK((uintptr_t)ret == 0x1122334455667788ULL, "the thread runs with the registers that were set");

	printf("%d failure(s)\n", fails);
	return fails != 0;
}
