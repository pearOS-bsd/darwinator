/*
 * The small Mach traps that spin loops, runtimes and libdispatch use: swtch_pri, swtch, semaphore_signal_thread, clock_sleep, mach_voucher_extract_attr_recipe, as on macOS 26.7.2.
 * The same binary runs on a Mac and on darwinator.
 *   cc -O1 -o machtraps tests/mac/machtraps.c && ./machtraps
 */
#include <sys/resource.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/clock.h>
#include <mach/mach_voucher.h>
#include <mach/semaphore.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern boolean_t swtch(void);
extern boolean_t swtch_pri(int);
extern kern_return_t mach_voucher_extract_attr_recipe(ipc_voucher_t, mach_voucher_attr_key_t, mach_voucher_attr_raw_recipe_t, mach_msg_type_number_t *);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static semaphore_t sem;
static volatile int woken[2], stop;
static void *
waiter(void *a)
{
	int i = (int)(intptr_t)a;

	semaphore_wait(sem);
	woken[i] = 1;
	return 0;
}
static void *busy(void *a) { while (!stop) sched_yield(); return 0; }

static uint64_t
ms(uint64_t t)
{
	mach_timebase_info_data_t tb;

	mach_timebase_info(&tb);
	return t * tb.numer / tb.denom / 1000000;
}

int
main(void)
{
	pthread_t a, b, y[64];
	kern_return_t kr;
	int r, s, n;

	r = swtch_pri(0); s = swtch();
	CHECK((r == 0 || r == 1) && (s == 0 || s == 1), "swtch_pri %d swtch %d", r, s);
	n = (int)sysconf(_SC_NPROCESSORS_ONLN) * 2;
	if (n > 64) n = 64;
	for (int i = 0; i < n; i++) pthread_create(&y[i], 0, busy, 0);
	usleep(100000);
	r = 0;
	for (int i = 0; i < 2000; i++) r |= swtch_pri(0);
	printf("info swtch_pri among busy threads: %d\n", r);
	CHECK(sched_yield() == 0, "sched_yield");
	stop = 1;
	for (int i = 0; i < n; i++) pthread_join(y[i], 0);

	/* semaphore_signal_thread: the named waiter, none, errors */
	CHECK(semaphore_create(mach_task_self(), &sem, SYNC_POLICY_FIFO, 0) == 0, "semaphore_create");
	pthread_create(&a, 0, waiter, (void *)0);
	pthread_create(&b, 0, waiter, (void *)1);
	usleep(200000);
	kr = semaphore_signal_thread(sem, pthread_mach_thread_np(pthread_self()));
	CHECK(kr == KERN_NOT_WAITING, "a thread that does not wait: %d", kr);
	kr = semaphore_signal_thread(sem, pthread_mach_thread_np(b));
	usleep(100000);
	CHECK(kr == 0 && woken[1] && !woken[0], "the named waiter: %d woke %d %d", kr, woken[0], woken[1]);
	kr = semaphore_signal_thread(sem, MACH_PORT_NULL);
	usleep(100000);
	CHECK(kr == 0 && woken[0], "any waiter: %d woke %d", kr, woken[0]);
	kr = semaphore_signal_thread(sem, MACH_PORT_NULL);
	CHECK(kr == KERN_NOT_WAITING, "no waiter: %d", kr);
	mach_timespec_t none = { 0, 0 };
	kr = semaphore_timedwait(sem, none);
	CHECK(kr == KERN_OPERATION_TIMED_OUT, "and nothing was posted: %d", kr);
	kr = semaphore_signal_thread(sem, mach_task_self());
	CHECK(kr == KERN_INVALID_ARGUMENT, "not a thread: %d", kr);
	pthread_join(a, 0); pthread_join(b, 0);
	semaphore_destroy(mach_task_self(), sem);

	/* clock_sleep */
	clock_serv_t clk;
	mach_timespec_t ts = { 0, 50000000 }, up, wake = { 0, 0 };
	host_get_clock_service(mach_host_self(), SYSTEM_CLOCK, &clk);
	uint64_t t0 = mach_absolute_time();
	kr = clock_sleep(clk, TIME_RELATIVE, ts, &wake);
	uint64_t el = ms(mach_absolute_time() - t0);
	CHECK(kr == 0 && el >= 49 && el < 500, "relative: %d after %llu ms", kr, el);
	clock_get_time(clk, &up);
	CHECK(wake.tv_sec <= up.tv_sec && wake.tv_sec + 2 > up.tv_sec, "wake time %u now %u", wake.tv_sec, up.tv_sec);
	ts = up; ts.tv_nsec += 60000000; if (ts.tv_nsec >= 1000000000) { ts.tv_nsec -= 1000000000; ts.tv_sec++; }
	t0 = mach_absolute_time();
	kr = clock_sleep(clk, TIME_ABSOLUTE, ts, &wake);
	el = ms(mach_absolute_time() - t0);
	CHECK(kr == 0 && el >= 50 && el < 500, "absolute: %d after %llu ms", kr, el);
	t0 = mach_absolute_time();
	kr = clock_sleep(clk, TIME_ABSOLUTE, up, &wake);
	CHECK(kr == 0 && ms(mach_absolute_time() - t0) < 20, "a time in the past: %d", kr);
	ts.tv_sec = 0; ts.tv_nsec = 2000000000;
	kr = clock_sleep(clk, TIME_RELATIVE, ts, &wake);
	CHECK(kr == KERN_INVALID_VALUE, "bad nanoseconds: %d", kr);

	/* mach_voucher_extract_attr_recipe: a voucher with user data gives its recipe back */
	ipc_voucher_t v = MACH_PORT_NULL;
	uint8_t recipe[512], in[24];
	mach_msg_type_number_t len;
	mach_voucher_attr_recipe_data_t head;
	memset(&head, 0, sizeof(head));
	head.key = MACH_VOUCHER_ATTR_KEY_USER_DATA; head.command = 211 /* MACH_VOUCHER_ATTR_USER_DATA_STORE */; head.content_size = 8;
	memcpy(in, &head, 16); memcpy(in + 16, "pearosud", 8);
	kr = host_create_mach_voucher(mach_host_self(), (mach_voucher_attr_raw_recipe_array_t)in, sizeof(in), &v);
	CHECK(kr == 0 && v != MACH_PORT_NULL, "user data voucher: %d", kr);
	len = sizeof(recipe);
	kr = mach_voucher_extract_attr_recipe(v, MACH_VOUCHER_ATTR_KEY_USER_DATA, recipe, &len);
	memcpy(&head, recipe, 16);
	CHECK(kr == 0 && len == 24 && head.key == 7 && head.command == 211 && head.previous_voucher == 0 && head.content_size == 8 && memcmp(recipe + 16, "pearosud", 8) == 0, "extract: %d len %u key %u command %u size %u", kr, len, head.key, head.command, head.content_size);
	len = sizeof(recipe);
	kr = mach_voucher_extract_attr_recipe(v, MACH_VOUCHER_ATTR_KEY_BANK, recipe, &len);
	printf("info a key the voucher has not: %d len %u\n", kr, len);
	len = 0;
	kr = mach_voucher_extract_attr_recipe(v, MACH_VOUCHER_ATTR_KEY_USER_DATA, recipe, &len);
	CHECK(kr == KERN_NO_SPACE, "no room: %d", kr);
	len = 6000;
	kr = mach_voucher_extract_attr_recipe(v, MACH_VOUCHER_ATTR_KEY_USER_DATA, recipe, &len);
	CHECK(kr == -307 /* MIG_ARRAY_TOO_LARGE */, "too large: %d", kr);
	len = sizeof(recipe);
	kr = mach_voucher_extract_attr_recipe(MACH_PORT_NULL, MACH_VOUCHER_ATTR_KEY_USER_DATA, recipe, &len);
	CHECK(kr == 0x10000003, "null voucher: %#x", kr);
	len = sizeof(recipe);
	kr = mach_voucher_extract_attr_recipe(mach_task_self(), MACH_VOUCHER_ATTR_KEY_USER_DATA, recipe, &len);
	printf("info not a voucher: %#x\n", kr);

	printf("machtraps: %d failure(s)\n", fails);
	return (fails != 0);
}
