/*
 * psynch condition variables under load, for Darwin's libpthread.  Built on macOS (clang cvbarrier.c), run there and under
 * darwinator: both print the same three lines and exit 0.
 *  1. a barrier with one wait and no loop: no wake up that this round's broadcast did not cause, no lost wake up;
 *  2. a queue filled with pthread_cond_signal: every item arrives;
 *  3. timed waits that expire, then a signal: the variable still works.
 */
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/time.h>
#include <unistd.h>

static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t c = PTHREAD_COND_INITIALIZER, qc = PTHREAD_COND_INITIALIZER;
static int waiting, threads;
static long generation, spurious, queued, taken;
static const int rounds = 20000;

static void barrier(void)
{
	pthread_mutex_lock(&m);
	if (++waiting < threads) {
		long g = generation;
		pthread_cond_wait(&c, &m);
		if (g == generation) {
			spurious++;
			while (g == generation)
				pthread_cond_wait(&c, &m);
		}
	} else {
		waiting = 0;
		generation++;
		pthread_cond_broadcast(&c);
	}
	pthread_mutex_unlock(&m);
}

static void *run(void *arg)
{
	for (int i = 0; i < rounds; i++)
		barrier();
	return arg;
}

static void *consume(void *arg)
{
	for (int i = 0; i < rounds; i++) {
		pthread_mutex_lock(&m);
		while (queued == 0)
			pthread_cond_wait(&qc, &m);
		queued--;
		taken++;
		pthread_mutex_unlock(&m);
	}
	return arg;
}

int main(void)
{
	static const int counts[] = { 2, 8, 32 };
	pthread_t t[32];

	alarm(300);
	for (int k = 0; k < 3; k++) {
		threads = counts[k];
		generation = 0;
		for (int i = 0; i < threads; i++)
			pthread_create(&t[i], 0, run, 0);
		for (int i = 0; i < threads; i++)
			pthread_join(t[i], 0);
		if (generation != rounds)
			return 1;
	}
	printf("barrier spurious %ld\n", spurious);

	for (int i = 0; i < 4; i++)
		pthread_create(&t[i], 0, consume, 0);
	for (int i = 0; i < 4 * rounds; i++) {
		pthread_mutex_lock(&m);
		queued++;
		pthread_cond_signal(&qc);
		pthread_mutex_unlock(&m);
	}
	for (int i = 0; i < 4; i++)
		pthread_join(t[i], 0);
	printf("queue taken %ld\n", taken);

	int expired = 0;
	for (int i = 0; i < 50; i++) {
		struct timeval now;
		gettimeofday(&now, 0);
		struct timespec until = { now.tv_sec, (now.tv_usec + 1000) * 1000L };
		if (until.tv_nsec >= 1000000000L) {
			until.tv_sec++;
			until.tv_nsec -= 1000000000L;
		}
		pthread_mutex_lock(&m);
		if (pthread_cond_timedwait(&qc, &m, &until) == ETIMEDOUT)
			expired++;
		pthread_mutex_unlock(&m);
	}
	pthread_create(&t[0], 0, consume, 0);
	for (int i = 0; i < rounds; i++) {
		pthread_mutex_lock(&m);
		queued++;
		pthread_cond_signal(&qc);
		pthread_mutex_unlock(&m);
	}
	pthread_join(t[0], 0);
	printf("timed out %d taken %ld\n", expired, taken);
	return spurious != 0 || taken != 5 * rounds;
}
