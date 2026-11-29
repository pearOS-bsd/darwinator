/* busypool: N serial dispatch queues block forever (as threads of the pool that wait in user space: a pipe read, a condition), then a Mach message is sent to a
 * port with a dispatch source; the source's handler must still run (XNU gives it a thread).  Prints "handled" or times out.  Build on a Mac: clang -o busypool busypool.c */
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv)
{
	int n = argc > 1 ? atoi(argv[1]) : 3;
	setvbuf(stdout, NULL, _IONBF, 0);
	if (n < 0) {		/* -K: one thread of the pool warms up and parks, then takes the request of a queue that blocks: no parked thread is left */
		dispatch_queue_t w = dispatch_queue_create("warm", DISPATCH_QUEUE_SERIAL);
		dispatch_sync(w, ^{});
		dispatch_async(w, ^{ });
		sleep(1);
		n = -n;
	}
	for (int i = 0; i < n; i++) {
		dispatch_queue_t q = dispatch_queue_create("busy", DISPATCH_QUEUE_SERIAL);
		int fd[2]; pipe(fd); int rfd = fd[0];
		dispatch_async(q, ^{ char c; read(rfd, &c, 1); });		/* blocks forever */
	}
	sleep(1);
	mach_port_t port; mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
	dispatch_queue_t sq = dispatch_queue_create("server", DISPATCH_QUEUE_SERIAL);
	dispatch_source_t s = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV, port, 0, sq);
	dispatch_source_set_event_handler(s, ^{
		struct { mach_msg_header_t h; char pad[64]; } m;
		mach_msg(&m.h, MACH_RCV_MSG, 0, sizeof m, port, 0, MACH_PORT_NULL);
		printf("handled\n"); exit(0);
	});
	dispatch_resume(s);
	sleep(1);
	mach_msg_header_t h = { MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof h, port, MACH_PORT_NULL, 0, 42 };
	mach_msg(&h, MACH_SEND_MSG, sizeof h, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
	printf("sent\n");
	sleep(5); printf("not handled\n"); return 1;
}
