/* parksig: threads of the pool are parked while the process forks and takes signals; none of that may bring a parked thread back to user space (XNU leaves them parked).  (darwinator returned
 * EINTR from workq_kernreturn then, and libpthread's start_wqthread ran into its trap: "died of signal 4", the Dock at some boots.)  Prints "parksig: ok".
 * Build on a Mac: clang parksig.c -o parksig */
#include <dispatch/dispatch.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int handled;
static void on_signal(int s) { (void)s; handled++; }

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc > 1) {					/* the child of the last part: threads that park, and a wait for the signal */
		dispatch_group_t g = dispatch_group_create();
		for (int i = 0; i < 8; i++)
			dispatch_group_async(g, dispatch_get_global_queue(0, 0), ^{ usleep(1000); });
		dispatch_group_wait(g, DISPATCH_TIME_FOREVER);
		pause();
		return 0;
	}
	signal(SIGUSR1, on_signal);
	/* the main thread blocks the signal: the kernel then picks another thread, a parked one included */
	sigset_t block; sigemptyset(&block); sigaddset(&block, SIGUSR1);
	dispatch_queue_t gq = dispatch_get_global_queue(0, 0);
	dispatch_sync(gq, ^{});
	dispatch_async(gq, ^{ });
	usleep(100000);
	pthread_sigmask(SIG_BLOCK, &block, NULL);
	dispatch_queue_t q = dispatch_get_global_queue(0, 0);
	__block int ran = 0;
	for (int round = 0; round < 200; round++) {
		dispatch_group_t g = dispatch_group_create();
		for (int i = 0; i < 8; i++)
			dispatch_group_async(g, q, ^{ __sync_fetch_and_add(&ran, 1); });
		dispatch_group_wait(g, DISPATCH_TIME_FOREVER);
		usleep(2000);					/* the threads park */
		kill(getpid(), SIGUSR1);
		pid_t c = fork();
		if (c == 0) _exit(0);
		if (c > 0) waitpid(c, NULL, 0);
		usleep(1000);
	}
	/* a stop and a continue while the threads are parked (a debugger, job control) */
	for (int round = 0; round < 20; round++) {
		dispatch_group_t g = dispatch_group_create();
		for (int i = 0; i < 8; i++)
			dispatch_group_async(g, q, ^{ __sync_fetch_and_add(&ran, 1); });
		dispatch_group_wait(g, DISPATCH_TIME_FOREVER);
		usleep(2000);
		pid_t self = getpid(), c = fork();
		if (c == 0) { kill(self, SIGSTOP); usleep(5000); kill(self, SIGCONT); _exit(0); }
		if (c > 0) waitpid(c, NULL, 0);
	}
	/* the end of a process with parked threads, by a signal it does not catch (timeout(1) ending the Dock) */
	for (int round = 0; round < 20; round++) {
		pid_t c = fork();
		if (c == 0) { execl(argv[0], argv[0], "park", (char *)NULL); _exit(1); }
		usleep(60000);
		kill(c, round & 1 ? SIGTERM : SIGSTOP);
		if (!(round & 1)) { usleep(5000); kill(c, SIGTERM); kill(c, SIGCONT); }
		waitpid(c, NULL, 0);
	}
	printf("parksig: ok (%d blocks, %d signals)\n", ran, handled);
	return 0;
}
