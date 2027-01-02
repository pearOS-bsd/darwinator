/*
 * Mach IPC between processes: ports are kernel objects that every task (here: every process of the Darwin kind) names with its own port names.
 *
 *   - rights: a name holds the receive right, send rights (a count), send-once rights, or nothing but a name that is dead;
 *   - messages: a header, an optional body with descriptors (port rights, out-of-line memory, out-of-line arrays of ports), data; they are copied into the
 *     queue of the port, the rights in them are held by the message until it is received;
 *   - the traps: mach_port_allocate, deallocate, mod_refs, insert_right, mach_reply_port, the self ports, mach_msg (send, receive, both, with timeouts);
 *   - the ports of a process that are special: task_self (0x203), host_self (0x1d03): messages sent to them are answered by the kernel (the MIG routines
 *     task_get_special_port, task_set_special_port, mach_ports_register and mach_ports_lookup; the others are not answered: the reply is an error);
 *   - fork: the child gets the special ports (bootstrap among them) and the registered ports of the parent; exit: the receive rights die (the senders see a dead port).
 *
 * What a launchd does (a registry of service names behind the bootstrap port) is a program of user space that holds the receive right of the bootstrap port
 * and hands it to its children; it needs nothing more than this.  Not here: the port-destroyed and send-once notifications, port attributes,
 * guards, the thread and host MIG routines (task_info, thread_create, host_info ...), voucher ports.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/capsicum.h>
#include <sys/ctype.h>
#include <sys/eventhandler.h>
#include <sys/sysctl.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/vnode.h>
#include <sys/mman.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/sched.h>
#include <sys/signal.h>
#include <sys/signalvar.h>
#include <sys/queue.h>
#include <sys/priority.h>
#include <sys/rtprio.h>
#include <sys/sx.h>
#include <sys/taskqueue.h>
#include <sys/syscallsubr.h>
#include <sys/smp.h>
#include <sys/pcpu.h>
#include <sys/ptrace.h>
#include <sys/vmmeter.h>
#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <sys/rwlock.h>
#include <vm/vm_object.h>
#include <vm/vm_extern.h>
#ifdef __amd64__
#include <machine/psl.h>
#include <machine/trap.h>
#endif
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <bsm/audit_kevents.h>

#include "mach_suspend.h"
#include "mach_state.h"
#include "iokit_methods.h"
#include "darwinator.h"
#include "codesign.h"
#include "darwin_stats.h"
#include "darwin_cpuid.h"
#include "darwinator_uc.h"
#include "iosurface.h"
#include "ioreg.h"
#include "net_xnu.h"

/* the first two arguments of a call (amd64 rdi/rsi/rdx; abort_with_reason's reason and message are in rsi and rdx, x1 and x2 on arm64) */
#if defined(__amd64__)
#define	PV_A(f)		((f)->tf_rsi)
#define	PV_B(f)		((f)->tf_rdx)
#else
#define	PV_A(f)		((f)->tf_x[1])
#define	PV_B(f)		((f)->tf_x[2])
#endif
/* user stack pointer / frame pointer of a trap frame (amd64 rsp, rbp; arm64 sp, x29) */
#if defined(__amd64__)
#define	TF_SP(f)	((f)->tf_rsp)
#define	TF_FP(f)	((f)->tf_rbp)
#else
#define	TF_SP(f)	((f)->tf_sp)
#define	TF_FP(f)	((f)->tf_x[29])
#endif

#define	KERN_SUCCESS		0
#define	KERN_INVALID_ADDRESS	1
#define	KERN_NO_SPACE		3
#define	KERN_INVALID_ARGUMENT	4
#define	KERN_FAILURE		5
#define	KERN_INVALID_NAME	15
#define	KERN_INVALID_RIGHT	17
#define	KERN_INVALID_VALUE	18

#define	MACH_PORT_RIGHT_SEND		0
#define	MACH_PORT_RIGHT_RECEIVE		1
#define	MACH_PORT_RIGHT_SEND_ONCE	2
#define	MACH_PORT_RIGHT_DEAD_NAME	4
#define	MM_MOVE_RECEIVE		16
#define	MM_MOVE_SEND		17
#define	MM_MOVE_SEND_ONCE	18
#define	MM_COPY_SEND		19
#define	MM_MAKE_SEND		20
#define	MM_MAKE_SEND_ONCE	21
#define	MACH_SEND_MSG		0x00000001
#define	MACH_SEND_TIMEOUT	0x00000010
#define	MACH_SEND_TIMED_OUT	0x10000004
#define	MACH_SEND_INTERRUPTED	0x10000007
#define	NXSET			15	/* sets a port can be in besides the first (16 in all): a fifth mach_port_insert_member used to be refused without a word (tests/c/psetmany.c) */
#define	MQ_QLIMIT		64	/* messages a port holds (XNU: MACH_PORT_QLIMIT_DEFAULT 5, up to 16 by mach_port_set_attributes); a sender to a full port waits */
#define	MQ_SEND_WAIT_MS		10000	/* the longest a send waits for room (XNU: for ever; a daemon of ours that stopped receiving must not freeze its senders for good) */
#define	MACH_RCV_MSG		0x00000002
#define	MACH_RCV_LARGE		0x00000004
#define	MACH_SEND_TIMEOUT	0x00000010
#define	MACH_RCV_TIMEOUT	0x00000100
#define	MACH_MSGH_BITS_COMPLEX	0x80000000u
#define	MACH_SEND_INVALID_DEST	0x10000003
#define	MACH_SEND_INVALID_RIGHT	0x10000007 + 0	/* replaced below */
#undef	MACH_SEND_INVALID_RIGHT
#define	MACH_SEND_INVALID_RIGHT	0x10000009
#define	MACH_SEND_INVALID_TYPE	0x1000000f
#define	MACH_SEND_INVALID_HEADER 0x10000010
#define	MACH_SEND_MSG_TOO_SMALL	0x10000008
#define	MACH_SEND_NO_BUFFER	0x1000000d
#define	MACH_SEND_INVALID_DATA	0x1000000c
#define	MACH_SEND_TOO_LARGE	0x10000007
#define	MACH_RCV_INVALID_NAME	0x10004002
#define	MACH_RCV_TIMED_OUT	0x10004003
#define	MACH_RCV_TOO_LARGE	0x10004004
#define	MACH_MSG_MAXSIZE	(1 << 20)		/* the message itself */
#define	MACH_OOL_MAXSIZE	(128u << 20)		/* one out-of-line region: XNU takes them as large as memory allows (virtual copy); CoreAnimation sends the pixels of a large window so (tests/c/oolbig.c) */

#define	KERN_TERMINATED		37
#define	KERN_OPERATION_TIMED_OUT 49
#define	KERN_NOT_WAITING	48
#define	VOUCHER_RECIPE_MAX	5120	/* MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE */
#define	VOUCHER_KEY_USER_DATA	7
#define	VOUCHER_USER_DATA_STORE	211
#define	MACH_PORT_RIGHT_PORT_SET 3
#define	NAME_TASK_SELF		0x203u
#define	NAME_HOST_SELF		0x1d03u
#define	NAME_THREAD_SELF	0x103u

MALLOC_DEFINE(M_DARWIN_IPC, "darwin_ipc", "Mach ports and messages");

enum { KP_PORT, KP_TASK, KP_HOST, KP_THREAD, KP_SET, KP_SEM, KP_FILE, KP_CLOCK, KP_BOOTSTRAP, KP_MEMENT, KP_IOKIT, KP_IOOBJ, KP_IOSURF, KP_TOKEN, KP_RESUME, KP_PSET };	/* KP_TOKEN: a task identity token (task_create_identity_token), kp/kpid name the task */	/* KP_IOSURF: a port of an IOSurface (IOSurfaceCreateMachPort), kpid is the surface's id */

struct kmsg;
struct kport {
	int		refs;			/* names (entries), messages that carry it, special and registered slots */
	bool		dead;
	int		kind;
	struct proc	*kp;			/* KP_TASK: the process */
	bool		susp;			/* a task_suspend2 token that still holds the task */
	int		thrholds;		/* KP_RESUME, the token of thread_suspend2: the holds of the thread kpid (of kp) that it stands for */
	struct kport	*rnext;			/* resume_tokens */
	pid_t		kpid;
	int		qn, waiters;
	TAILQ_HEAD(, kmsg) q;
	struct kport	*set;			/* the port set that this port is a member of ... */
	struct kport	*xset[NXSET];		/* ... and the others (as in XNU a port can be in several sets: CFRunLoop puts the port of a source of kCFRunLoopCommonModes in the set of every mode: default, event tracking, modal panel, AppKit's and the program's own) */
	int		count;			/* KP_SEM: the value */
	struct kport	*dn_port;		/* a dead-name notification is sent here when this port dies (mach_port_request_notification) */
	struct kport	*pd_port;		/* MACH_NOTIFY_PORT_DESTROYED (69): the receive right goes here, not away, when its holder destroys it (launchd keeps a job's port this way) */
	struct file	*fp;			/* KP_FILE: a fileport holds the open file */
	void		*io;			/* KP_IOOBJ: the entry, iterator, connection or notification (struct ioobj) */
	struct kport	*ns_port;		/* a no-more-senders notification (id 70) is sent here when no task has a send right to this port */
	uint32_t	mscount;		/* the make-send count: send rights made from the receive right (MAKE_SEND), as XNU counts them */
	uint32_t	ns_sync;		/* the no-more-senders request fires only once mscount >= this (XNU: ipc_port_nsrequest) */
	int		srights;		/* the send rights that the tasks' names hold (XNU: ip_srights), kept by e_send() */
	bool		nsdirty;		/* on ns_dirty: ns_check() looks at the port */
	STAILQ_ENTRY(kport) nslink;
	uint32_t	dn_name;		/* the name that the requester has for this port */
	struct timeout_task *timer;		/* KP_PORT made by mk_timer_create: the expiry sends a message to the port itself */
	bool		dbglong;		/* debug 3: the last arm was for more than 5 ms (the display link, not the 1 ms timers of a run loop) */
	LIST_ENTRY(kport) tlink;		/* every port with a timer is on timers: the module cancels them before it goes away (a callout that fires into unloaded code is a panic) */
	bool		intimers;
	struct vm_object *mobj;			/* KP_MEMENT: a memory entry, the pages of an object of the VM that can be mapped into other tasks (mach_make_memory_entry, mach_vm_map) */
	uint64_t	moff, msize;		/* ... where it starts in the object and how long it is */
	int		mprot;
	bool		voucher;		/* a voucher of host_create_mach_voucher ... */
	uint8_t		*vch;			/* ... with this user data */
	uint32_t	vchlen;
	bool		armed;			/* the timer holds a reference on the port while armed */
	uint64_t	deadline;		/* the uptime of the expiry, in nanoseconds */
	uint32_t		qlimit;			/* mach_port_set_attributes: what get_attributes gives back (0: the default, 5); not enforced */
	uint64_t	context;		/* mach_port_set_context: comes back in the trailer of every message received from this port (libxpc keeps the context of a call here and reads it from the trailer) */
	struct knlist	kl;			/* the kqueue events of Darwin's EVFILT_MACHPORT: the notes of the kqueues that watch this port (or port set) */
	bool		bglobal;		/* this port is (or was) the bootstrap port of the system domain: a task whose slot holds it dead is moved to the live one of the system (a private domain's dead port stays dead, as on XNU) */
};

struct kcarry { struct kport *port; int disp; uint32_t nameoff; };	/* a right in a message; nameoff: where its name goes in the data */
struct kool { uint8_t *data; uint32_t size; uint32_t off; int type; int disp; uint32_t count; struct kport **ports; };

/* the port descriptors a message may carry.  8 was too few: a CoreAnimation commit of a window with text sends one memory entry for each image of its layer tree (the menu-bar
 * images of AppKit, 1280 x 30 with a title in each layer: 9 ports + the stream), and the send failed with MACH_SEND_INVALID_DATA, so the window server never got those layers */
#define	KMSG_MAXCARRY	64
/* A message with more port descriptors than that is allocated bigger (kmsg_send: the table carry[] is the last member, the allocation is longer).  XNU has no such limit: CoreAnimation sends one memory entry for each image of a layer tree,
 * and the commit of a window with a grid of 12 or more tiles (Font Book) had 65 or more ports: the send failed with MACH_SEND_INVALID_DATA and the window server never got the commit that makes the window (no render window, no picture).
 * The bound below is a sanity limit for the memory one message may pin (8192 descriptors are 98 kB of 12 byte descriptors in the message and 196 kB here). */
#define	KMSG_MAXCARRY_BIG	8192
struct kmsg {
	TAILQ_ENTRY(kmsg)	link;
	uint64_t		seq;			/* arrival order over all ports (MQ_ENQ): a receive on a port set takes the port whose first message is the oldest */
	uint32_t		size;
	uint8_t			*data;
	int32_t			spid, suid, sgid;	/* the sender (0: the kernel), for the trailer of the receiver */
	int32_t			sasid;			/* the audit session of the sender: 100000 + its real uid, the id getaudit_addr gives */
	struct kcarry		reply;		/* the local port of the header: the reply right */
	int			ncarry;
	int			maxcarry;		/* the length of carry[]: KMSG_MAXCARRY, more for a message that came with more port descriptors (0: a message made by the kernel, one right) */
	int			nool;
	struct kool		ool[32];
	struct kcarry		carry[KMSG_MAXCARRY];	/* last: see KMSG_MAXCARRY_BIG */
};

/* every queued message gets the next number: a port set is served in the order the messages arrived (XNU's port set wakes its members in the order they got a message), not by the position of the port's name */
static uint64_t mq_seq;
#define	MQ_ENQ(q, m)	do { (m)->seq = ++mq_seq; TAILQ_INSERT_TAIL((q), (m), link); } while (0)

struct kent { bool used, recv; int send, sonce; uint32_t name; struct kport *port; };
/* the names of a task: chunks of KC_SZ entries that are made when the names run out and never move (a pointer to an entry stays good while others are added).  A fixed table of 1024 names
 * made every receive after the 1024th right fail: carender-stub (one port per CAContext, per fence, per image) could not take the memory entries of a commit after about nine
 * menu openings of the Finder, the rows of the menu came without their text.  XNU has no such limit. */
#define	KC_SZ	1024
#define	KC_N	256
#define	KT_N	256
/* exception handlers (task_/thread_set_exception_ports): per exception type (EXC_BAD_ACCESS 1 ... EXC_CORPSE_NOTIFY 13) a port that gets a message, the behavior (EXCEPTION_DEFAULT 1,
 * _STATE 2, _STATE_IDENTITY 3, plus MACH_EXCEPTION_CODES 0x80000000) and the thread state flavor.  WTF registers them for every thread (WTF::registerThreadForMachExceptionHandling).
 * A fault is sent to them (exceptions delivered to the handler ports, below). */
#define	KEXC_N		14
#define	KEXC_TH		32
struct kexc { struct kport *port; uint32_t behavior; int flavor; };
struct ktask {
	bool		used;
	struct proc	*p;
	pid_t		pid;
	uint32_t	next;
	struct kent	*ch[KC_N];
	uint32_t	nch;
	struct kport	*special[8];
	struct kport	*reg[3];
	struct kexc	texc[KEXC_N];		/* task_set_exception_ports: the handlers of the task, one per exception type */
	struct { lwpid_t tid; struct kexc e[KEXC_N]; } thexc[KEXC_TH];	/* thread_set_exception_ports: the handlers of single threads (tid 0: free slot) */
	uint64_t	dyld_addr, dyld_size;	/* task_info(TASK_DYLD_INFO): dyld_all_image_infos */
	bool		dyld_final;		/* dyld moved it once (proc_info SET_DYLD_IMAGES): no further change */
	uint64_t	exe_lo, exe_hi;		/* where the loader put the bytes of the executable */
	uint8_t		uuid[16];		/* LC_UUID of the executable */
};
#define	KE_CNT(t)	((t)->nch * KC_SZ)
#define	KENT(t, i)	(&(t)->ch[(i) / KC_SZ][(i) % KC_SZ])
static struct ktask *kt_tab[KT_N];
static pid_t port_receiver_pid(struct kport *p, int *inset);
extern int darwin_realtime;
/* The thread that a thread port names.  A port with kpid 0 is NAME_THREAD_SELF, "the thread that asks".  But libpthread keeps that same name in the TSD of the MAIN thread
 * (pthread_mach_thread_np(main) is 0x103), so when another thread passes it to thread_suspend / thread_get_state it means the main thread: libpas' scavenger (bmalloc, in
 * WebContent) suspends every thread with a local cache that way, and darwinator parked the scavenger itself while it held the heap lock: the whole process stopped
 * (tests/webkit/thr.c).  Another thread's use of the name therefore gets the first (main) thread of the process. */
static lwpid_t
kport_thread_tid(const struct kport *dest, struct thread *td)
{
	struct thread *t2;
	lwpid_t main_tid;

	if (dest->kpid != 0)
		return ((lwpid_t)dest->kpid);
	/* the main thread is the oldest: thread ids rise with creation, so it has the lowest id of the live threads */
	main_tid = td->td_tid;
	PROC_LOCK(td->td_proc);
	FOREACH_THREAD_IN_PROC(td->td_proc, t2)
		if (t2->td_tid < main_tid)
			main_tid = t2->td_tid;
	PROC_UNLOCK(td->td_proc);
	return (main_tid);
}
/* the process of a thread port (a port without one names a thread of the caller) */
static pid_t
kport_thread_pid(const struct kport *dest, struct thread *td)
{
	return (dest->kp != NULL ? dest->kp->p_pid : td->td_proc->p_pid);
}
static uint32_t rd32(const uint8_t *b, size_t off) { uint32_t v; memcpy(&v, b + off, 4); return (v); }
static void wr32(uint8_t *b, size_t off, uint32_t v) { memcpy(b + off, &v, 4); }

static void kp_unref(struct kport *p);
static struct kport *resume_tokens;	/* the ports of thread_suspend2, one a thread; they are not held from here */
void darwin_exc_catch(struct proc *p);

/* thread_set_exception_ports / task_set_exception_ports request: header, descriptor count, the port (descriptor of 12 bytes at 28), NDR, exception_mask (48), behavior (52), flavor (56).
 * The mask picks the exception types (bit n: type n); each of them gets the new port (MACH_PORT_NULL clears it).  Returns the kern_return_t. */
static int
kexc_set(struct ktask *t, struct kmsg *m, const uint8_t *d, lwpid_t tid, bool task)
{
	struct kexc *e;
	struct kport *np = m->ncarry == 1 ? m->carry[0].port : NULL;
	uint32_t mask, behavior;
	int flavor, i, k;

	if (m->size < 60)
		return (KERN_INVALID_ARGUMENT);
	mask = rd32(d, 48); behavior = rd32(d, 52); flavor = (int)rd32(d, 56);
	if (darwin_debug >= 1)
		printf("darwinator: %s: set_exception_ports %s tid %d: mask %#x behavior %#x flavor %d port %p (ncarry %d, size %u)\n", curthread->td_proc->p_comm, task ? "task" : "thread", (int)tid, mask, behavior, flavor, np, m->ncarry, m->size);
	if ((mask & ~0x3ffeU) != 0)		/* a mask of 0 is valid (xnu: no type is set, success) */
		return (KERN_INVALID_ARGUMENT);
	if (np != NULL && np->dead)
		return (KERN_INVALID_ARGUMENT);
	if (np != NULL && (behavior & ~0x80000000U) < 1)
		return (KERN_INVALID_ARGUMENT);
	if (np != NULL && ((behavior & ~0x80000000U) > 3))
		return (KERN_INVALID_ARGUMENT);
	if (task)
		e = t->texc;
	else {
		for (i = 0, k = -1; i < KEXC_TH; i++) {
			if (t->thexc[i].tid == tid) { k = i; break; }
			if (k < 0 && t->thexc[i].tid == 0) k = i;
		}
		if (k < 0)
			return (6);			/* KERN_RESOURCE_SHORTAGE */
		t->thexc[k].tid = tid;
		e = t->thexc[k].e;
	}
	for (i = 1; i < KEXC_N; i++) {
		if ((mask & (1U << i)) == 0)
			continue;
		if (e[i].port != NULL)
			kp_unref(e[i].port);
		e[i].port = np;
		if (np != NULL)
			np->refs++;
		e[i].behavior = behavior; e[i].flavor = flavor;
	}
	if (np != NULL && mask != 0)
		darwin_exc_catch(t->p);			/* the faults of the process now go to the handlers (the sentinel catcher) */
	return (KERN_SUCCESS);
}
static void mq_wake(struct kport *p);
static void kq_post(struct kport *p);

/* task_/thread_get_exception_ports and _swap_exception_ports: the handlers of the types in mask, one entry for each (port, behavior, flavor), as XNU
 * groups them (osfmk/kern/ipc_tt.c).  The reply has 32 port descriptors (array[*:32]), then the count and the three arrays.  e is NULL: a thread that never had a
 * handler (an empty answer to get, zeroes to swap). */
static void
kexc_reply(struct kmsg *req, int id, const struct kexc *old, uint32_t mask)
{
	struct kexc group[KEXC_N];
	uint32_t masks[KEXC_N], n = 0, i, j, size;
	struct kmsg *r;
	struct kport *rp;
	uint8_t *d;

	if (req->reply.port == NULL || req->reply.port->dead)
		return;
	rp = req->reply.port;
	for (i = 1; old != NULL && i < KEXC_N; i++) {
		if ((mask & (1U << i)) == 0)
			continue;
		for (j = 0; j < n; j++)
			if (group[j].port == old[i].port && group[j].behavior == old[i].behavior && group[j].flavor == old[i].flavor)
				break;
		if (j == n) {
			group[n] = old[i];
			masks[n++] = 0;
		}
		masks[j] |= 1U << i;
	}
	size = 424 + 12 * n;
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = d = malloc(size, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->size = size;
	wr32(d, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
	wr32(d, 4, size); wr32(d, 20, id + 100); wr32(d, 24, 32);
	for (i = 0; i < 32; i++) {
		struct kport *p = i < n ? group[i].port : NULL;

		if (p != NULL)
			p->refs++;
		r->carry[i].port = p; r->carry[i].disp = p != NULL ? MM_MOVE_SEND : 0; r->carry[i].nameoff = 28 + 12 * i;
		d[28 + 12 * i + 10] = MM_MOVE_SEND;
	}
	r->ncarry = 32;
	wr32(d, 416, 1);			/* NDR: little endian */
	wr32(d, 420, n);
	for (i = 0; i < n; i++) {
		wr32(d, 424 + 4 * i, masks[i]);
		wr32(d, 424 + 4 * n + 4 * i, group[i].behavior);
		wr32(d, 424 + 8 * n + 4 * i, (uint32_t)group[i].flavor);
	}
	MQ_ENQ(&rp->q, r);
	rp->qn++; kq_post(rp);
	mq_wake(rp);
}

/* the handlers of the thread tid: NULL when it never had one */
static struct kexc *
kexc_thread(struct ktask *t, lwpid_t tid)
{
	int i;

	for (i = 0; i < KEXC_TH; i++)
		if (t->thexc[i].tid == tid)
			return (t->thexc[i].e);
	return (NULL);
}

/* the bootstrap port of the system: the receive right that the task which acts as launchd sets with task_set_special_port(TASK_BOOTSTRAP_PORT); every task without one gets a send right to it (like the inheritance of the bootstrap port in a Mac).  While nobody serves it, the kernel answers as a launchd without services (KP_BOOTSTRAP). */
static struct kport *boot_global;
/* The bootstrap domains.  On a Mac the bootstrap port of a task is inherited from its parent (fork, exec and posix_spawn keep it), launchd gives every domain (system, user/<uid>,
 * gui/<uid>, pid/<pid>) its own port and a task moves to another domain by task_set_special_port(TASK_BOOTSTRAP_PORT) (launchctl bsexec / asuser, _vprocmgr_move_subset_to_user).
 * Here the root launchd of the system (the first task of uid 0 that sets a bootstrap port while no live one is the system's) owns boot_global, which a task with no bootstrap port
 * of its own (it did not come from a launchd) gets.  Any other task that serves its own bootstrap port (it holds the receive right of what it sets: a second launchd, started by
 * anyone) is the root of a private tree of domains: the tasks that descend from it inherit that port and never see the system's, and its messages say that the sender is the
 * process 1 (libxpc checks "bootstrap port must lead to PID 1" on every answer, for the launchd of whichever domain the task has).  domroot is the list of those tasks. */
#define	DOMROOT_N	32
static pid_t domroot[DOMROOT_N];
static bool
is_domroot(pid_t pid)
{
	int i;

	for (i = 0; i < DOMROOT_N; i++)
		if (domroot[i] == pid)
			return (true);
	return (false);
}
static int ndomroots, system_launchd_pid;	/* sysctl kern.darwinator.bootstrap_domains: the launchds that serve a bootstrap port; bootstrap_system_pid: the one of the system domain (0: none) */
SYSCTL_DECL(_kern_darwinator);
SYSCTL_INT(_kern_darwinator, OID_AUTO, bootstrap_domains, CTLFLAG_RD, &ndomroots, 0, "the tasks that serve a bootstrap port (the system's launchd and the launchds of private domains)");
SYSCTL_INT(_kern_darwinator, OID_AUTO, bootstrap_system_pid, CTLFLAG_RD, &system_launchd_pid, 0, "the pid of the launchd that owns the bootstrap port of the system (0: none)");
static void
domroot_set(pid_t pid, bool on)
{
	int i, freei = -1;

	for (i = 0; i < DOMROOT_N; i++) {
		if (domroot[i] == pid) { if (!on) { domroot[i] = 0; ndomroots--; if (system_launchd_pid == pid) system_launchd_pid = 0; } return; }
		if (domroot[i] == 0 && freei < 0) freei = i;
	}
	if (on && freei >= 0) {
		domroot[freei] = pid;
		ndomroots++;
	}
}
static struct sx km_sx;
static LIST_HEAD(, kport) timers = LIST_HEAD_INITIALIZER(timers);
static struct mtx timers_mtx;
MTX_SYSINIT(darwin_timers, &timers_mtx, "darwin mk timers", MTX_DEF);
static struct mtx kl_mtx;
MTX_SYSINIT(darwin_kl, &kl_mtx, "darwin mach knotes", MTX_DEF);
SX_SYSINIT(darwin_mach, &km_sx, "darwin mach ipc");

/* ---- ports and names (the lock is held) ---- */

static struct kport *
kp_new(int kind)
{
	struct kport *p = malloc(sizeof(*p), M_DARWIN_IPC, M_WAITOK | M_ZERO);

	p->refs = 1;
	p->kind = kind;
	TAILQ_INIT(&p->q);
	knlist_init_mtx(&p->kl, &kl_mtx);
	return (p);
}

static void kmsg_free(struct kmsg *m);
struct ioobj;
static void io_obj_free(struct ioobj *);
static void mq_wake(struct kport *p);
static void kmsg_discard(struct kmsg *m);
static void kq_post(struct kport *p);
static void kq_post_set(struct kport *set);
static void set_leave(struct kport *p);

/*
 * No-more-senders requests.  A port is looked at only when one of its send rights went away (e_send, a message thrown away, a new request): the old table of 32 requests was full
 * after a few minutes of a session (every later request was dropped without a word), and it counted the rights of all 32 by scanning every name of every task on every
 * mach_port_deallocate (16-60 ms under the lock with 110000 names: the whole desktop slowed down, a new Finder window took 22 s).
 */
static STAILQ_HEAD(, kport) ns_dirty = STAILQ_HEAD_INITIALIZER(ns_dirty);

static void
ns_mark(struct kport *p)
{
	if (p != NULL && p->ns_port != NULL && !p->nsdirty) {
		p->nsdirty = true; p->refs++;
		STAILQ_INSERT_TAIL(&ns_dirty, p, nslink);
	}
}

/* the only way to change the send rights of a name: the count of the port follows */
static void
e_send(struct kent *e, int delta)
{
	e->send += delta;
	e->port->srights += delta;
	if (delta < 0)
		ns_mark(e->port);
}

static bool
disp_is_send(int disp)
{
	return (disp == MM_MOVE_SEND || disp == MM_COPY_SEND || disp == MM_MAKE_SEND);
}

static void
kp_unref(struct kport *p)
{
	struct kmsg *m;

	if (p == NULL || --p->refs > 0)
		return;
	if (p->susp)				/* a suspension token that nobody used: the task runs again */
		(void)darwin_task_resume(curthread, p->kpid, 0);
	if (p->kind == KP_RESUME) {		/* the last right to the token of thread_suspend2 went: the thread runs again (XNU thread_suspension_no_senders) */
		struct kport **pp;

		for (pp = &resume_tokens; *pp != NULL && *pp != p; pp = &(*pp)->rnext)
			;
		if (*pp == p)
			*pp = p->rnext;
		for (; p->thrholds > 0; p->thrholds--)
			(void)darwin_thread_resume(curthread, p->kp->p_pid, (lwpid_t)p->kpid);
	}
	if (p->dn_port != NULL) { struct kport *n = p->dn_port; p->dn_port = NULL; kp_unref(n); }
	if (p->pd_port != NULL) { struct kport *n = p->pd_port; p->pd_port = NULL; kp_unref(n); }
	if (p->ns_port != NULL) { struct kport *n = p->ns_port; p->ns_port = NULL; kp_unref(n); }
	while ((m = TAILQ_FIRST(&p->q)) != NULL) {
		TAILQ_REMOVE(&p->q, m, link);
		kmsg_discard(m);
	}
	if (p->fp != NULL)
		(void)fdrop(p->fp, curthread);
	if (p->io != NULL) {
		struct ioobj *o = p->io;

		p->io = NULL;
		io_obj_free(o);
	}
	if (p->intimers) {
		mtx_lock(&timers_mtx);
		if (p->intimers) { LIST_REMOVE(p, tlink); p->intimers = false; }
		mtx_unlock(&timers_mtx);
	}
	if (p->timer != NULL)
		free(p->timer, M_DARWIN_IPC);
	free(p->vch, M_DARWIN_IPC);
	if (p->mobj != NULL)
		vm_object_deallocate(p->mobj);
	if (p->kind == KP_IOSURF)
		iosurface_port_unref((uint32_t)p->kpid);
	knlist_delete(&p->kl, curthread, 0);
	knlist_destroy(&p->kl);
	free(p, M_DARWIN_IPC);
}

static void
kmsg_free(struct kmsg *m)
{
	int i, j;
	bool held = sx_xlocked(&km_sx);		/* some senders that give up free their message after they dropped the lock: the reference counts and ns_dirty need it */

	if (!held)
		sx_xlock(&km_sx);

	if (m->reply.port != NULL) kp_unref(m->reply.port);
	for (i = 0; i < m->ncarry; i++) {
		if (disp_is_send(m->carry[i].disp)) ns_mark(m->carry[i].port);	/* not received (right_in clears the port) */
		kp_unref(m->carry[i].port);
	}
	for (i = 0; i < m->nool; i++) {
		if (m->ool[i].data != NULL) free(m->ool[i].data, M_DARWIN_IPC);
		if (m->ool[i].ports != NULL) {
			for (j = 0; j < (int)m->ool[i].count; j++) {
				if (disp_is_send(m->ool[i].disp)) ns_mark(m->ool[i].ports[j]);
				kp_unref(m->ool[i].ports[j]);
			}
			free(m->ool[i].ports, M_DARWIN_IPC);
		}
	}
	free(m->data, M_DARWIN_IPC);
	free(m, M_DARWIN_IPC);
	if (!held)
		sx_xunlock(&km_sx);
}

static void sonce_destroyed(struct kport *p, int n);
static void port_die(struct kport *p);

/*
 * A message that was queued on a port and is thrown away unread (the port died): XNU destroys the rights it carries, and a send-once reply right that is destroyed tells its port
 * (MACH_NOTIFY_SEND_ONCE), so that a sender waiting for the answer gets an error instead of waiting for ever (tests/c/portdie.c; a request to a daemon that was being replaced).
 */
static void
kmsg_discard(struct kmsg *m)
{
	if (m->reply.port != NULL && (m->reply.disp == MM_MOVE_SEND_ONCE || m->reply.disp == MM_MAKE_SEND_ONCE))
		sonce_destroyed(m->reply.port, 1);
	for (int i = 0; i < m->ncarry; i++)		/* a receive right that nobody will ever hold (a port-destroyed notification to a launchd that ended): the port is dead */
		if (m->carry[i].disp == MM_MOVE_RECEIVE && m->carry[i].port != NULL && !m->carry[i].port->dead)
			port_die(m->carry[i].port);
	kmsg_free(m);
}

static struct ktask *
kt_get(struct proc *p, bool create)
{
	int i, freei = -1;
	struct ktask *t;

	for (i = 0; i < KT_N; i++) {
		if (kt_tab[i] != NULL && kt_tab[i]->used && kt_tab[i]->p == p && kt_tab[i]->pid == p->p_pid)
			return (kt_tab[i]);
		if ((kt_tab[i] == NULL || !kt_tab[i]->used) && freei < 0)
			freei = i;
	}
	if (!create || freei < 0)
		return (NULL);
	if (kt_tab[freei] == NULL)
		kt_tab[freei] = malloc(sizeof(**kt_tab), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	t = kt_tab[freei];
	for (i = 0; i < KC_N; i++)
		if (t->ch[i] != NULL)
			free(t->ch[i], M_DARWIN_IPC);
	memset(t, 0, sizeof(*t));
	t->used = true; t->p = p; t->pid = p->p_pid; t->next = 0x10;
	return (t);
}

static struct kent *
ent_by_name(struct ktask *t, uint32_t name)
{
	int i;

	for (i = 0; i < KE_CNT(t); i++)
		if (KENT(t, i)->used && KENT(t, i)->name == name)
			return (KENT(t, i));
	return (NULL);
}

static struct kent *
ent_by_port(struct ktask *t, struct kport *p)
{
	int i;

	for (i = 0; i < KE_CNT(t); i++)
		if (KENT(t, i)->used && KENT(t, i)->port == p)
			return (KENT(t, i));
	return (NULL);
}

/* a name for the port in this task (the same name when the task has one already); the right is added; the entry takes a reference when it is new */
static struct kent *
ent_add(struct ktask *t, struct kport *p, int right_kind)
{
	struct kent *e = ent_by_port(t, p);
	int i;

	if (e == NULL) {
		for (i = 0; i < KE_CNT(t) && KENT(t, i)->used; i++)
			;
		if (i == KE_CNT(t)) {
			if (t->nch == KC_N)
				return (NULL);
			t->ch[t->nch] = malloc(KC_SZ * sizeof(struct kent), M_DARWIN_IPC, M_WAITOK | M_ZERO);
			t->nch++;
		}
		e = KENT(t, i);
		memset(e, 0, sizeof(*e));
		e->used = true; e->port = p; p->refs++;
		e->name = (t->next++ << 8) | 3;
	}
	switch (right_kind) {
	case MM_MOVE_RECEIVE: e->recv = true; break;
	case MM_MOVE_SEND: case MM_COPY_SEND: case MM_MAKE_SEND: e_send(e, 1); break;
	case MM_MOVE_SEND_ONCE: case MM_MAKE_SEND_ONCE: e->sonce++; break;
	default: break;
	}
	return (e);
}

static void
ent_drop_if_empty(struct kent *e)
{
	if (e->used && !e->recv && e->send == 0 && e->sonce == 0) {
		kp_unref(e->port);
		e->used = false;
	}
}

/* a task with the names that every task has */
static struct ktask *
kt_task(struct proc *p)
{
	struct ktask *t = kt_get(p, false);
	struct kport *tp, *hp;
	struct kent *e;

	if (t != NULL)
		return (t);
	if ((t = kt_get(p, true)) == NULL)
		return (NULL);
	tp = kp_new(KP_TASK); tp->kp = p; tp->kpid = p->p_pid;
	hp = kp_new(KP_HOST);
	e = ent_add(t, tp, MM_MAKE_SEND); e->name = NAME_TASK_SELF; tp->refs--;	/* the entry holds the reference that kp_new gave */
	e = ent_add(t, hp, MM_MAKE_SEND); e->name = NAME_HOST_SELF; hp->refs--;
	{
		struct kport *th = kp_new(KP_THREAD);		/* thread_self: kpid 0 means the thread that asks */

		th->kp = p;
		e = ent_add(t, th, MM_MAKE_SEND); e->name = NAME_THREAD_SELF; th->refs--;
	}
	t->next = 0x20;
	return (t);
}

static void notify_dead_name(struct kport *to, uint32_t name);
static void ns_check(void);

/* the receive right of the entry is gone: the port is dead for everybody */
static void
port_die(struct kport *p)
{
	struct kmsg *m;

	p->dead = true;
	p->set = NULL;
	memset(p->xset, 0, sizeof(p->xset));
	if (p->ns_port != NULL) {		/* a no-senders request goes with the port (and a port that asked to be told itself would keep itself alive) */
		struct kport *np = p->ns_port;

		p->ns_port = NULL;
		kp_unref(np);
	}
	if (p->pd_port != NULL) {
		struct kport *np = p->pd_port;

		p->pd_port = NULL;
		kp_unref(np);
	}
	if (p->dn_port != NULL) {
		struct kport *np = p->dn_port;

		p->dn_port = NULL;
		notify_dead_name(np, p->dn_name);
		kp_unref(np);
	}
	mq_wake(p);
	while ((m = TAILQ_FIRST(&p->q)) != NULL) {
		TAILQ_REMOVE(&p->q, m, link);
		kmsg_discard(m);
	}
	p->qn = 0;
	mq_wake(p);
	wakeup(&p->q);			/* the senders that wait for room in the queue */
}

/* The holder of the receive right destroys it (or ends).  With a port-destroyed request the right is not destroyed: it moves, with the queued messages, into a
 * MACH_NOTIFY_PORT_DESTROYED message (XNU: ipc_port_destroy); senders see no change.  The request is used up.  Without one the port dies. */
static void
receive_gone(struct kport *p)
{
	struct kport *to = p->pd_port;
	struct kmsg *r;
	uint8_t *d;

	if (to == NULL || to->dead || p->dead) {
		port_die(p);
		return;
	}
	p->pd_port = NULL;
	set_leave(p);
	if (p->ns_port != NULL) {		/* the new holder asks again */
		struct kport *np = p->ns_port;

		p->ns_port = NULL;
		kp_unref(np);
	}
	mq_wake(p);
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = d = malloc(40, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->size = 40;
	wr32(d, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
	wr32(d, 4, 40); wr32(d, 20, 69); wr32(d, 24, 1);	/* one port descriptor: name, pad, disposition, type */
	r->ncarry = 1;
	r->carry[0].port = p; p->refs++;
	r->carry[0].disp = MM_MOVE_RECEIVE;
	r->carry[0].nameoff = 28;
	MQ_ENQ(&to->q, r);
	to->qn++; kq_post(to);
	mq_wake(to);
	kp_unref(to);
}

/* ---- the traps of ports ---- */

static int
kr_ret(struct thread *td, int kr)
{
	if (kr != 0 && darwin_debug >= 2)
		DPRINTF("%s[%d]: mach trap %u -> kr %d\n", td->td_proc->p_comm, td->td_proc->p_pid, td->td_sa.code - DARWIN_MACH_BASE, kr);
	td->td_retval[0] = (register_t)(uint32_t)kr;
	return (0);
}

/* ---- EVFILT_MACHPORT: the kqueue filter of Darwin that tells that a port (or a port set) has a message; libdispatch's mach sources and so XPC are built on it ----
 * FreeBSD has no free filter slot, so the slot of EVFILT_EMPTY (sockets whose send buffer is empty: used by nobody) takes it, and the kevent calls of Darwin programs name it -8.  The port is found in
 * the translation of the change (syscalls_event.c) and handed over through ext[2], checked against the table of the registrations that are on their way.  With MACH_RCV_MSG in the options the
 * event brings the message with it: the kernel receives it when the event is handed out (darwin_mach_event_receive). */
#define	EVFILT_MACHPORT_SLOT	EVFILT_EMPTY
static struct { struct kport *port; lwpid_t tid; } ev_pending[32];

static bool
pset_has(const struct kport *p, const struct kport *s)
{
	int i;

	if (p->set == s) return (true);
	for (i = 0; i < NXSET; i++)
		if (p->xset[i] == s) return (true);
	return (false);
}

/* SIGKILL is on its way (pending is enough: a receive that another sender woke must not take the message with it) or the process is ending.  Read without the lock: kill(2)
 * has set the bit before it returns. */
static bool
killed(struct thread *td)
{
	return ((td->td_proc->p_flag & (P_WKILLED | P_SINGLE_EXIT)) != 0 || SIGISMEMBER(td->td_sigqueue.sq_signals, SIGKILL) ||
	    SIGISMEMBER(td->td_proc->p_sigqueue.sq_signals, SIGKILL));
}

/* the port goes into the set (the sets that it is in already stay) */
static bool
pset_add(struct kport *p, struct kport *s)
{
	int i;

	if (pset_has(p, s)) return (true);
	if (p->set == NULL) { p->set = s; return (true); }
	for (i = 0; i < NXSET; i++)
		if (p->xset[i] == NULL) { p->xset[i] = s; return (true); }
	return (false);
}

/* the port leaves the set s (s == NULL: all of them) */
static void
pset_del(struct kport *p, struct kport *s)
{
	int i;

	if (p->set != NULL && (s == NULL || p->set == s)) {
		if (p->set->qn >= p->qn) p->set->qn -= p->qn;
		p->set = NULL;
	}
	for (i = 0; i < NXSET; i++)
		if (p->xset[i] != NULL && (s == NULL || p->xset[i] == s)) {
			if (p->xset[i]->qn >= p->qn) p->xset[i]->qn -= p->qn;
			p->xset[i] = NULL;
		}
	if (p->set == NULL)			/* the first slot is the one that is looked at */
		for (i = 0; i < NXSET; i++)
			if (p->xset[i] != NULL) { p->set = p->xset[i]; p->xset[i] = NULL; break; }
}

static void
set_leave(struct kport *p)
{
	pset_del(p, NULL);
}

static void
kq_post(struct kport *p)
{
	if (darwin_debug >= 2 && (p->kl.kl_list.slh_first != NULL || (p->set != NULL && p->set->kl.kl_list.slh_first != NULL)))
		printf("darwinator: kq_post port %p (qn %d)\n", p, p->qn);
	if (p->set != NULL) {
		p->set->qn++;
		KNOTE_UNLOCKED(&p->set->kl, 0);
	}
	{
		int xi;

		for (xi = 0; xi < NXSET; xi++)
			if (p->xset[xi] != NULL) {
				p->xset[xi]->qn++;
				KNOTE_UNLOCKED(&p->xset[xi]->kl, 0);
			}
	}
	KNOTE_UNLOCKED(&p->kl, 0);
}

static void
kq_post_set(struct kport *set)
{
	KNOTE_UNLOCKED(&set->kl, 0);
}

/* wake what sleeps for a message on this port: a thread that receives on the port, on the port set it is a member of, or on one of the other sets.  The kernel's own messages (the replies of the routines it
 * answers itself, no-more-senders and dead-name notifications) woke the port only: a thread blocked on the port set of a run loop slept until some other message came, a resize request or a timer tick of a
 * Finder window was handled 6 s late, until the next click (e2e s36); send_msg and the timers already woke the sets */
static void
mq_wake(struct kport *p)
{
	int xi;

	wakeup(p);
	if (p->set != NULL)
		wakeup(p->set);
	for (xi = 0; xi < NXSET; xi++)
		if (p->xset[xi] != NULL)
			wakeup(p->xset[xi]);
}

static int
mp_attach(struct knote *kn)
{
	struct kport *p = (struct kport *)(uintptr_t)kn->kn_kevent.ext[2];
	int i, ok = 0;

	if (curthread->td_proc->p_sysent != &darwin_sysvec)
		return (EINVAL);
	sx_xlock(&km_sx);
	for (i = 0; i < (int)nitems(ev_pending); i++)
		if (ev_pending[i].port == p && p != NULL && ev_pending[i].tid == curthread->td_tid) { ev_pending[i].port = NULL; ok = 1; break; }
	sx_xunlock(&km_sx);
	if (darwin_debug >= 1)
		printf("darwinator: %s[%d]: EVFILT_MACHPORT attach port %p kind %d: %s\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, p, p ? p->kind : -1, ok ? "ok" : "refused");
	if (!ok)
		return (EINVAL);
	kn->kn_hook = p;
	knlist_add(&p->kl, kn, 0);
	return (0);
}

static void
mp_detach(struct knote *kn)
{
	if (kn->kn_knlist != NULL)
		knlist_remove(kn->kn_knlist, kn, 0);
	kn->kn_hook = NULL;
}

static int
mp_event(struct knote *kn, long hint __unused)
{
	struct kport *p = kn->kn_hook;

	if (p == NULL || p->dead) {			/* the port is gone: the event is delivered once (EV_VANISHED) and the note goes (the program may free what udata points at: a second event would find it freed) */
		kn->kn_flags |= EV_EOF | EV_ONESHOT;
		return (1);
	}
	kn->kn_data = p->qn;
	return (p->qn > 0);
}

static const struct filterops mp_filterops = {
	.f_isfd = 0,
	.f_attach = mp_attach,
	.f_detach = mp_detach,
	.f_event = mp_event,
};

/* the port of the name in the task of the thread, for a change that adds an event: a pointer that mp_attach accepts once */
void *
darwin_mach_port_for_event(struct thread *td, uint32_t name)
{
	struct ktask *t;
	struct kent *e;
	struct kport *p = NULL;
	int i;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, name)) != NULL && e->recv) {
		for (i = 0; i < (int)nitems(ev_pending); i++)
			if (ev_pending[i].port == NULL) { ev_pending[i].port = e->port; ev_pending[i].tid = td->td_tid; p = e->port; break; }
	}
	sx_xunlock(&km_sx);
	return (p);
}


static int
darwin_port_allocate(struct thread *td, struct darwin_args *uap)	/* (target, right, *name) */
{
	struct ktask *t;
	struct kport *p;
	struct kent *e;
	uint32_t name;
	int kr = KERN_SUCCESS;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) == NULL || ((int)uap->a[1] != MACH_PORT_RIGHT_RECEIVE && (int)uap->a[1] != MACH_PORT_RIGHT_PORT_SET)) {
		sx_xunlock(&km_sx);
		return (kr_ret(td, (int)uap->a[1] == MACH_PORT_RIGHT_RECEIVE ? KERN_NO_SPACE : KERN_INVALID_VALUE));
	}
	p = kp_new((int)uap->a[1] == MACH_PORT_RIGHT_PORT_SET ? KP_SET : KP_PORT);
	e = ent_add(t, p, MM_MOVE_RECEIVE);
	p->refs--;
	if (e == NULL) { kp_unref(p); kr = KERN_NO_SPACE; }
	name = e != NULL ? e->name : 0;
	sx_xunlock(&km_sx);
	if (kr == KERN_SUCCESS && copyout(&name, (void *)uap->a[2], sizeof(name)) != 0)
		kr = KERN_INVALID_ADDRESS;
	return (kr_ret(td, kr));
}

/* _kernelrpc_mach_port_construct_trap(target, options *, context, *name): a receive right, with the options of mach_port_options_t (flags in the first word: 0x10 is MPO_INSERT_SEND_RIGHT) */
static int
darwin_port_construct(struct thread *td, struct darwin_args *uap)
{
	struct ktask *t;
	struct kport *p;
	struct kent *e;
	uint32_t flags = 0, name = 0;
	int kr = KERN_SUCCESS;

	if (uap->a[1] != 0 && copyin((void *)uap->a[1], &flags, sizeof(flags)) != 0)
		return (kr_ret(td, KERN_INVALID_ADDRESS));
	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) == NULL) {
		sx_xunlock(&km_sx);
		return (kr_ret(td, KERN_NO_SPACE));
	}
	p = kp_new(KP_PORT);
	p->context = (uint64_t)uap->a[2];		/* the context, or the guard with MPO_CONTEXT_AS_GUARD (both are ip_context in XNU): libxpc keeps the context of a call here and reads it back from the trailer of the messages */
	e = ent_add(t, p, MM_MOVE_RECEIVE);
	p->refs--;
	if (e == NULL) { kp_unref(p); kr = KERN_NO_SPACE; }
	else {
		if (flags & 0x10)
			e_send(e, 1);
		name = e->name;
	}
	sx_xunlock(&km_sx);
	if (kr == KERN_SUCCESS && copyout(&name, (void *)uap->a[3], sizeof(name)) != 0)
		kr = KERN_INVALID_ADDRESS;
	return (kr_ret(td, kr));
}

/* _kernelrpc_mach_port_destruct_trap(target, name, srdelta, guard): the receive right goes, and srdelta (negative) send rights */
static int
darwin_port_destruct(struct thread *td, struct darwin_args *uap)
{
	struct ktask *t;
	struct kent *e;
	int kr = KERN_INVALID_NAME, srdelta = (int)uap->a[2];

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, (uint32_t)uap->a[1])) != NULL) {
		kr = KERN_SUCCESS;
		if (e->recv) { e->recv = false; receive_gone(e->port); }
		if (srdelta < 0 && e->send >= -srdelta) e_send(e, srdelta);
		ent_drop_if_empty(e);
		ns_check();
	}
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

/* thread_get_special_reply_port (50): the special reply port of the thread (libdispatch and XPC reply on it); made on the first call, the same name after that */
static int
darwin_thread_special_reply_port(struct thread *td, struct darwin_args *uap __unused)
{
	static struct { pid_t pid; lwpid_t tid; uint32_t name; } cache[64];
	struct ktask *t;
	struct kport *p;
	struct kent *e;
	uint32_t name = 0;
	int i, slot = -1;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL) {
		for (i = 0; i < 64; i++) {
			if (cache[i].pid == td->td_proc->p_pid && cache[i].tid == td->td_tid && (e = ent_by_name(t, cache[i].name)) != NULL && e->recv) {
				name = cache[i].name;
				break;
			}
			if (slot < 0 && (cache[i].pid == 0))
				slot = i;
		}
		if (name == 0) {
			p = kp_new(KP_PORT);
			e = ent_add(t, p, MM_MOVE_RECEIVE);
			p->refs--;
			if (e != NULL) {
				name = e->name;
				if (slot < 0)
					slot = (int)(td->td_tid % 64);
				cache[slot].pid = td->td_proc->p_pid; cache[slot].tid = td->td_tid; cache[slot].name = name;
			} else
				kp_unref(p);
		}
	}
	sx_xunlock(&km_sx);
	td->td_retval[0] = name;
	return (0);
}

/* host_create_mach_voucher_trap (70)(host, recipes, size, *voucher): a voucher is a port (libdispatch makes them for its queues); of the recipes only user data is kept (mach_voucher_extract_attr_recipe gives it back) */
static int
darwin_host_create_voucher(struct thread *td, struct darwin_args *uap)
{
	struct ktask *t;
	struct kport *p;
	struct kent *e;
	uint32_t name = 0;
	int kr = KERN_SUCCESS;
	uint32_t size = (uint32_t)uap->a[2], off, head[4], len = 0;
	uint8_t *raw = NULL, *data = NULL;

	if (size > 0 && size <= VOUCHER_RECIPE_MAX) {
		raw = malloc(size, M_DARWIN_IPC, M_WAITOK);
		if (copyin((void *)uap->a[1], raw, size) != 0) {
			free(raw, M_DARWIN_IPC);
			return (kr_ret(td, KERN_INVALID_ADDRESS));
		}
		for (off = 0; off + sizeof(head) <= size; off += sizeof(head) + head[3]) {	/* key, command, previous voucher, content size, content */
			memcpy(head, raw + off, sizeof(head));
			if (head[3] > size - off - sizeof(head))
				break;
			if (head[0] == VOUCHER_KEY_USER_DATA && head[1] == VOUCHER_USER_DATA_STORE && head[3] > 0) {
				data = raw + off + sizeof(head);
				len = head[3];
			}
		}
	}

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) == NULL) {
		sx_xunlock(&km_sx);
		free(raw, M_DARWIN_IPC);
		return (kr_ret(td, KERN_NO_SPACE));
	}
	p = kp_new(KP_PORT);
	p->voucher = true;
	if (data != NULL) {
		p->vch = malloc(len, M_DARWIN_IPC, M_WAITOK);
		memcpy(p->vch, data, len);
		p->vchlen = len;
	}
	e = ent_add(t, p, MM_MAKE_SEND);
	p->refs--;
	if (e != NULL) name = e->name; else { kp_unref(p); kr = KERN_NO_SPACE; }
	sx_xunlock(&km_sx);
	free(raw, M_DARWIN_IPC);
	if (kr == KERN_SUCCESS && copyout(&name, (void *)uap->a[3], sizeof(name)) != 0)
		kr = KERN_INVALID_ADDRESS;
	return (kr_ret(td, kr));
}

static int
darwin_port_insert_right(struct thread *td, struct darwin_args *uap)	/* (target, name, poly, polyPoly): a send right for a port that this task names */
{
	struct ktask *t;
	struct kent *e;
	int kr = KERN_INVALID_NAME, disp = (int)uap->a[3];

	sx_xlock(&km_sx);
	t = kt_task(td->td_proc);
	if (t != NULL && (e = ent_by_name(t, (uint32_t)uap->a[2])) != NULL && (uint32_t)uap->a[1] == (uint32_t)uap->a[2]) {
		if ((disp == MM_MAKE_SEND && e->recv) || ((disp == MM_COPY_SEND || disp == MM_MOVE_SEND) && e->send > 0)) {
			if (disp != MM_MOVE_SEND) e_send(e, 1);
			if (disp == MM_MAKE_SEND) e->port->mscount++;
			kr = KERN_SUCCESS;
		} else
			kr = KERN_INVALID_RIGHT;
	}
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

static void notify_id(struct kport *to, int nid, uint32_t arg);

/* a send-once right that is destroyed without being used: its port (a reply port that somebody waits on) gets MACH_NOTIFY_SEND_ONCE (71), so that the waiter knows no answer will come */
static void
sonce_destroyed(struct kport *p, int n)
{
	if (darwin_debug)
		printf("darwinator: send-once right destroyed (port %p, dead %d, waiters %d)\n", p, p->dead, p->waiters);
	while (n-- > 0)
		notify_id(p, 71, 0);
}

/* MACH_PORT_NULL and MACH_PORT_DEAD are no names at all: XNU answers success for dropping a send or send-once right of them (measured on macOS
 * 26.7.2, tests/c/nullport.c).  securityd's ServerChild deallocates a port it never got and throws on any error. */
static bool
name_is_nobody(uint32_t name)
{
	return (name == 0 || name == ~0u);
}

static int
darwin_port_deallocate(struct thread *td, struct darwin_args *uap)	/* (target, name): one send or send-once right, or the dead name */
{
	struct ktask *t;
	struct kent *e;
	int kr = KERN_INVALID_NAME;

	if (name_is_nobody((uint32_t)uap->a[1]))
		return (kr_ret(td, KERN_SUCCESS));
	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, (uint32_t)uap->a[1])) != NULL) {
		if (e->send > 0) { e_send(e, -1); kr = KERN_SUCCESS; }
		else if (e->sonce > 0) { e->sonce--; kr = KERN_SUCCESS; sonce_destroyed(e->port, 1); }
		else if (e->recv) kr = KERN_INVALID_RIGHT;
		ent_drop_if_empty(e);
		ns_check();
	}
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

static int
darwin_port_mod_refs(struct thread *td, struct darwin_args *uap)	/* (target, name, right, delta) */
{
	struct ktask *t;
	struct kent *e;
	int kr = KERN_INVALID_NAME, right = (int)uap->a[2], delta = (int)uap->a[3];

	if (name_is_nobody((uint32_t)uap->a[1]) && (right == MACH_PORT_RIGHT_SEND || right == MACH_PORT_RIGHT_SEND_ONCE))
		return (kr_ret(td, KERN_SUCCESS));
	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, (uint32_t)uap->a[1])) != NULL) {
		kr = KERN_INVALID_RIGHT;
		if (((right == MACH_PORT_RIGHT_RECEIVE && delta < 0) || (right == MACH_PORT_RIGHT_PORT_SET && delta == -1 && e->port->kind == KP_SET)) && e->recv) {	/* a port set is freed by its own right (CoreSymbolication) */
			e->recv = false;
			receive_gone(e->port);
			kr = KERN_SUCCESS;
		} else if (right == MACH_PORT_RIGHT_SEND && delta < 0 && e->send >= -delta) {
			e_send(e, delta); kr = KERN_SUCCESS;
			ns_check();
		} else if (right == MACH_PORT_RIGHT_SEND && delta > 0 && e->send > 0) {
			e_send(e, delta); kr = KERN_SUCCESS;
		} else if (right == MACH_PORT_RIGHT_SEND_ONCE && delta < 0 && e->sonce >= -delta) {
			e->sonce += delta; kr = KERN_SUCCESS;
			sonce_destroyed(e->port, -delta);
		}
		ent_drop_if_empty(e);
	}
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

static int
darwin_mach_reply_port(struct thread *td, struct darwin_args *uap __unused)
{
	struct ktask *t;
	struct kport *p;
	struct kent *e;
	uint32_t name = 0;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL) {
		p = kp_new(KP_PORT);
		e = ent_add(t, p, MM_MOVE_RECEIVE);
		p->refs--;
		if (e != NULL) name = e->name; else kp_unref(p);
	}
	sx_xunlock(&km_sx);
	td->td_retval[0] = name;
	return (0);
}

/* task_self_trap, host_self_trap, thread_self_trap: the name of the port, and (as on a Mac) one more send right to it, that the caller usually deallocates */
static int
self_port(struct thread *td, uint32_t name)
{
	struct ktask *t;
	struct kent *e;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, name)) != NULL && e->send < 4096)
		e_send(e, 1);
	sx_xunlock(&km_sx);
	td->td_retval[0] = name;
	return (0);
}
/* _kernelrpc_mach_vm_purgable_control_trap(target, address, control, int *state): memory is never purgeable here: it is always non-volatile (the state that is asked for or set comes back as the old one, 0) */
static int
darwin_vm_purgable_control(struct thread *td, struct darwin_args *uap)
{
	int ctl = (int)uap->a[2], zero = 0, kr = KERN_SUCCESS;

	if (ctl == 0 || ctl == 1 || ctl == 3) {			/* VM_PURGABLE_SET_STATE, GET_STATE, SET_STATE_FROM_KERNEL */
		if (uap->a[3] == 0 || copyout(&zero, (void *)uap->a[3], sizeof(zero)) != 0)
			kr = KERN_INVALID_ADDRESS;
	}							/* PURGE_ALL (2): nothing to purge */
	td->td_retval[0] = (register_t)kr;
	return (0);
}
static int darwin_self_task(struct thread *td, struct darwin_args *uap __unused) { return (self_port(td, NAME_TASK_SELF)); }
static int darwin_self_host(struct thread *td, struct darwin_args *uap __unused) { return (self_port(td, NAME_HOST_SELF)); }
/* The thread id behind a thread port name of the calling task (mach_thread_self, the name libpthread keeps in the thread's TSD and gives to __pthread_kill), or -1.
 * Apple's abort() ends with pthread_kill(pthread_self(), SIGABRT) = __pthread_kill(name, SIGABRT): taking the name for a thread id made it fail with ESRCH, abort() went on
 * to its trap instruction and every abort of a Mach program (an assertion, an uncaught exception, HIToolbox's "is damaged ... Aborting") ended as "died of signal 4". */
long
darwin_thread_port_tid(struct thread *td, uint32_t name)
{
	struct ktask *t;
	struct kent *e = NULL;
	long tid = -1;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, name)) != NULL && e->port->kind == KP_THREAD && e->port->kp == td->td_proc)
		tid = e->port->kpid != 0 ? (long)e->port->kpid : (long)td->td_tid;
	else if (e == NULL && (name & 0xff) == 0x03 && (name >> 8) >= PID_MAX) {
		/* the name that libpthread has in the TSD of a thread it made, (thread id << 8) | 3 (darwin_thread_kport): it has no entry before the first message to it, but abort() of a second thread
		 * does pthread_kill(pthread_self()) with it (without this the kill failed with ESRCH, abort went on to its trap instruction and the thread died of SIGILL, not SIGABRT) */
		struct thread *other = tdfind((lwpid_t)(name >> 8), td->td_proc->p_pid);

		if (other != NULL) {
			PROC_UNLOCK(other->td_proc);
			tid = (long)(name >> 8);
		}
	}
	sx_xunlock(&km_sx);
	return (tid);
}

/* thread_self_trap: every thread has a name of its own (libdispatch and libpthread take the name as the id of the thread: with one name for all, dispatch_sync took the owner of a queue for itself) */
static int
darwin_self_thread(struct thread *td, struct darwin_args *uap __unused)
{
	struct ktask *t;
	struct kent *e = NULL;
	uint32_t name = NAME_THREAD_SELF;
	int i;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL) {
		for (i = 0; i < KE_CNT(t); i++)
			if (KENT(t, i)->used && KENT(t, i)->port->kind == KP_THREAD && KENT(t, i)->port->kpid == (pid_t)td->td_tid && KENT(t, i)->port->kp == td->td_proc) { e = KENT(t, i); break; }
		if (e == NULL) {
			struct kport *th = kp_new(KP_THREAD);

			th->kp = td->td_proc; th->kpid = td->td_tid;
			e = ent_add(t, th, MM_MAKE_SEND);
			th->refs--;
		}
		if (e != NULL) {
			if (e->send < 4096) e_send(e, 1);
			name = e->name;
		}
	}
	sx_xunlock(&km_sx);
	td->td_retval[0] = name;
	return (0);
}


static int
darwin_port_move_member(struct thread *td, struct darwin_args *uap)	/* (target, member, after): the member goes into the set "after" (0: out of its set) */
{
	struct ktask *t;
	struct kent *m, *a = NULL;
	int kr = KERN_INVALID_NAME;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (m = ent_by_name(t, (uint32_t)uap->a[1])) != NULL) {
		kr = KERN_INVALID_RIGHT;
		if (m->recv && m->port->kind == KP_PORT) {
			if ((uint32_t)uap->a[2] == 0) { set_leave(m->port); kr = KERN_SUCCESS; }
			else if ((a = ent_by_name(t, (uint32_t)uap->a[2])) != NULL && a->recv && a->port->kind == KP_SET) { if (!pset_has(m->port, a->port) && pset_add(m->port, a->port)) { a->port->qn += m->port->qn; wakeup(a->port); if (a->port->qn > 0) kq_post_set(a->port); } kr = KERN_SUCCESS; }
		}
	}
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

static uint32_t entry_type(const struct kent *e);

static int
darwin_port_extract_member(struct thread *td, struct darwin_args *uap)	/* (target, member, set) */
{
	struct ktask *t;
	struct kent *m, *a;
	int kr = KERN_INVALID_NAME;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (m = ent_by_name(t, (uint32_t)uap->a[1])) != NULL) {
		kr = KERN_INVALID_RIGHT;
		if ((a = ent_by_name(t, (uint32_t)uap->a[2])) != NULL && a->port->kind == KP_SET) {
			kr = 12 /* KERN_NOT_IN_SET */;
			if (pset_has(m->port, a->port)) { pset_del(m->port, a->port); kr = KERN_SUCCESS; }
		}
	}
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

static int
darwin_port_type_trap(struct thread *td, struct darwin_args *uap)	/* (target, name, *type) */
{
	struct ktask *t;
	struct kent *e;
	int kr = KERN_INVALID_NAME;
	uint32_t ty = 0;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, (uint32_t)uap->a[1])) != NULL) {
		ty = entry_type(e);
		kr = KERN_SUCCESS;
	}
	sx_xunlock(&km_sx);
	if (kr == KERN_SUCCESS && copyout(&ty, (void *)uap->a[2], 4) != 0)
		kr = KERN_INVALID_ADDRESS;
	return (kr_ret(td, kr));
}

static int
darwin_generate_activity_id(struct thread *td, struct darwin_args *uap)	/* (target, count, *id) */
{
	static volatile uint64_t next = 1;
	uint64_t id = atomic_fetchadd_64(&next, MAX(1, (uint32_t)uap->a[1]));

	if (copyout(&id, (void *)uap->a[2], 8) != 0)
		return (kr_ret(td, KERN_INVALID_ADDRESS));
	return (kr_ret(td, KERN_SUCCESS));
}

/* ---- mk_timer: a port that receives a message when its time comes (traps 91-95) ---- */

static uint64_t uptime_ns(void);

static void
mk_timer_fire(void *arg, int pending __unused)
{
	struct kport *p = arg;
	struct kmsg *r;
	uint8_t *d;

	sx_xlock(&km_sx);
	if (p->armed) {
		p->armed = false;
		if (darwin_debug >= 3 && p->dbglong)
			printf("darwinator: mk_timer fire (port %p, dead %d, late %jd us, queued %d)\n", p, (int)p->dead, (intmax_t)(((int64_t)uptime_ns() - (int64_t)p->deadline) / 1000), (int)p->qn);
		/* one expiry message at a time, as XNU (mk_timer_expire sends the timer's one preallocated message; it can go out again only after the program received it): a run loop that re-arms its timer port
		 * more often than it receives (CFRunLoop arms on every pass, the Dock's three 60 Hz timers) had a queue of 880 expiry messages in 10 s, and because a receive on a port set serves the oldest
		 * message first, every other source of the loop (the event tap's data, the notifications) waited behind them: a click reached the Dock 5 to 13 s late (e2e s13), popups, drags and the
		 * desktop click of the Finder came late or never within the harness's waits (tests/c/mktimer.c) */
		if (!p->dead && p->qn == 0) {
			r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->data = d = malloc(48, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->size = 48;			/* mk_timer_expire_msg_t: the header and three 64-bit words, all zero (a Mac receives 48 bytes, seen with SwiftUI/tools/msgtrace.c): CoreAnimation's display timer reads the three words */
			wr32(d, 0, MM_MOVE_SEND_ONCE);
			wr32(d, 4, 48);
			MQ_ENQ(&p->q, r);
			p->qn++; kq_post(p);
			wakeup(p);
			if (p->set != NULL) wakeup(p->set);
			{ int xi; for (xi = 0; xi < NXSET; xi++) if (p->xset[xi] != NULL) wakeup(p->xset[xi]); }
		}
		kp_unref(p);
	}
	sx_xunlock(&km_sx);
}

static uint64_t
uptime_ns(void)
{
	return (darwin_mach_abs());
}

static int
darwin_mk_timer_create(struct thread *td, struct darwin_args *uap __unused)
{
	struct ktask *t;
	struct kport *p;
	struct kent *e;
	uint32_t name = 0;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL) {
		p = kp_new(KP_PORT);
		p->timer = malloc(sizeof(*p->timer), M_DARWIN_IPC, M_WAITOK | M_ZERO);
		TIMEOUT_TASK_INIT(taskqueue_thread, p->timer, 0, mk_timer_fire, p);
		mtx_lock(&timers_mtx);
		LIST_INSERT_HEAD(&timers, p, tlink); p->intimers = true;
		mtx_unlock(&timers_mtx);
		e = ent_add(t, p, MM_MOVE_RECEIVE);
		p->refs--;
		if (e == NULL) kp_unref(p); else name = e->name;
	}
	sx_xunlock(&km_sx);
	td->td_retval[0] = name;
	return (0);
}

static struct kport *
timer_of(struct thread *td, uint32_t name)
{
	struct ktask *t = kt_task(td->td_proc);
	struct kent *e = t != NULL ? ent_by_name(t, name) : NULL;

	return (e != NULL && e->recv && e->port->timer != NULL ? e->port : NULL);
}

static int
timer_stop(struct kport *p)		/* the lock is held: the time that was left, or 0 */
{
	uint64_t now = uptime_ns();
	int left = 0;

	if (p->armed) {
		left = p->deadline > now ? p->deadline - now : 0;
		if (taskqueue_cancel_timeout(taskqueue_thread, p->timer, NULL) == 0) {
			p->armed = false;
			p->refs--;
		}
	}
	return (left);
}

static int
darwin_mk_timer_destroy(struct thread *td, struct darwin_args *uap)
{
	struct ktask *t;
	struct kent *e;
	struct kport *p;
	int kr = KERN_INVALID_NAME;

	sx_xlock(&km_sx);
	if ((p = timer_of(td, (uint32_t)uap->a[0])) != NULL && (t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, (uint32_t)uap->a[0])) != NULL) {
		(void)timer_stop(p);
		e->recv = false;
		port_die(p);
		ent_drop_if_empty(e);
		ns_check();
		kr = KERN_SUCCESS;
	}
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

static int
timer_arm(struct thread *td, uint32_t name, uint64_t deadline)
{
	struct kport *p;
	int kr = KERN_INVALID_NAME;
	uint64_t now = uptime_ns();

	sx_xlock(&km_sx);
	if ((p = timer_of(td, name)) != NULL) {
		(void)timer_stop(p);
		p->deadline = deadline;
		p->armed = true;
		p->refs++;
		p->dbglong = deadline > now && deadline - now > 5000000;
		if (darwin_debug >= 3 && p->dbglong)
			printf("darwinator: %s[%d]: mk_timer arm %u: in %jd ms (deadline %ju, now %ju)\n", td->td_proc->p_comm, td->td_proc->p_pid, name, (intmax_t)((int64_t)(deadline - now) / 1000000), (uintmax_t)deadline, (uintmax_t)now);
		/* the time is given in sbintime (a high resolution timer), not in ticks: with hz = 100 a tick is 10 ms and a timer of 16.67 ms (the display link of CoreAnimation) fired up to 10 ms early, which CoreAnimation
		 * takes for a missed vsync and does not deliver the tick */
		taskqueue_enqueue_timeout_sbt(taskqueue_thread, p->timer, deadline > now ? nstosbt((int64_t)(deadline - now)) : 0, 0, 0);
		kr = KERN_SUCCESS;
	}
	sx_xunlock(&km_sx);
	return (kr);
}

static int
darwin_mk_timer_arm(struct thread *td, struct darwin_args *uap)		/* (name, expire_time) */
{
	return (kr_ret(td, timer_arm(td, (uint32_t)uap->a[0], uap->a[1])));
}

/* debug 5: what CoreAnimation's display link looks like when its timer is armed (the thread is inside DisplayLink::callback or its timer handler): scan the user stack for a pointer to a DisplayLink (begin / end
 * of the item array at +0x78 / +0x80 and the display at +0x8 are heap pointers) and print the link (0x140 bytes) and its first item (0x130 bytes).  The offsets are from the decompilation of QuartzCore (26.7.2). */
static void
dl_dump(struct thread *td)
{
	uint64_t stk[512], v, b, e, hdr[2];
	uint8_t buf[0x140];
	uint64_t sp = TF_SP(td->td_frame);
	int i, n = 0, k;

	if (copyin((void *)sp, stk, sizeof(stk)) != 0)
		return;
	for (i = 0; i < 512 && n < 2; i++) {
		v = stk[i];
		if (v < 0x600000000000ULL || v > 0x60ffffffffffULL || (v & 7) != 0)
			continue;
		if (copyin((void *)(v + 0x78), hdr, 16) != 0)
			continue;
		b = hdr[0]; e = hdr[1];
		if (b < 0x600000000000ULL || b > 0x60ffffffffffULL || e <= b || e - b > 0x100 || ((e - b) & 7) != 0)
			continue;
		if (copyin((void *)v, buf, sizeof(buf)) != 0)
			continue;
		printf("darwinator: DL link %#jx (stack slot %d): items %ju:", (uintmax_t)v, i, (uintmax_t)((e - b) / 8));
		for (k = 0; k < (int)sizeof(buf); k += 8)
			printf("%s%016jx", k % 32 == 0 ? "\n  " : " ", (uintmax_t)*(uint64_t *)(buf + k));
		printf("\n");
		{	/* the items (up to 4) */
			uint64_t it, j;

			for (j = 0; j < (e - b) / 8 && j < 4; j++) {
				if (copyin((void *)(b + 8 * j), &it, 8) == 0 && copyin((void *)it, buf, 0x130) == 0) {
					printf("darwinator: DL item %ju at %#jx:", (uintmax_t)j, (uintmax_t)it);
					for (k = 0; k < 0x130; k += 8)
						printf("%s%016jx", k % 32 == 0 ? "\n  " : " ", (uintmax_t)*(uint64_t *)(buf + k));
					printf("\n");
				}
			}
		}
		n++;
	}
}

static int
darwin_mk_timer_arm_leeway(struct thread *td, struct darwin_args *uap)	/* (name, mk_timer_flags, mk_timer_expire_time, mk_timer_leeway): the time is absolute or relative */
{
	uint64_t t = uap->a[2];

	if ((uap->a[1] & 1) == 0)
		t += uptime_ns();
	if (darwin_debug >= 5 && t > uptime_ns() + 5000000) {
		static int dumps;

		if ((strncmp(td->td_proc->p_comm, "akh", 3) == 0 || strncmp(td->td_proc->p_comm, "Hello", 5) == 0) && dumps++ % 40 == 0)
			dl_dump(td);
	}
	return (kr_ret(td, timer_arm(td, (uint32_t)uap->a[0], t)));
}

static int
darwin_mk_timer_cancel(struct thread *td, struct darwin_args *uap)	/* (name, *result_time) */
{
	struct kport *p;
	uint64_t left = 0;
	int kr = KERN_INVALID_NAME;

	sx_xlock(&km_sx);
	if ((p = timer_of(td, (uint32_t)uap->a[0])) != NULL) {
		left = timer_stop(p);
		kr = KERN_SUCCESS;
	}
	sx_xunlock(&km_sx);
	if (kr == KERN_SUCCESS && uap->a[1] != 0 && copyout(&left, (void *)uap->a[1], 8) != 0)
		kr = KERN_INVALID_ADDRESS;
	return (kr_ret(td, kr));
}

/* mach_port_guard / mach_port_unguard (traps 41 and 42): the guard is the context of the port (ip_context in XNU, the one that comes back in the trailer of a message); libxpc guards a port with the pointer of what it belongs to and reads it from the trailer of the answers */
static int
darwin_port_guard(struct thread *td, struct darwin_args *uap)	/* (target, name, guard[, strict]) */
{
	struct ktask *t;
	struct kent *e;
	int kr = KERN_INVALID_NAME;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, (uint32_t)uap->a[1])) != NULL) {
		kr = KERN_SUCCESS;
		if (e->recv)
			e->port->context = (uint64_t)uap->a[2];
	}
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

static int
darwin_port_unguard(struct thread *td, struct darwin_args *uap)	/* (target, name, guard) */
{
	struct ktask *t;
	struct kent *e;
	int kr = KERN_INVALID_NAME;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, (uint32_t)uap->a[1])) != NULL) {
		kr = KERN_SUCCESS;
		if (e->recv && e->port->context == (uint64_t)uap->a[2])
			e->port->context = 0;
	}
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

/* ---- Mach semaphores: a port whose kind is a semaphore; created with the MIG routine of the task port, used with the traps ---- */

static struct kport *
sem_of(struct thread *td, uint32_t name, int *kr)
{
	struct ktask *t = kt_task(td->td_proc);
	struct kent *e = t != NULL ? ent_by_name(t, name) : NULL;

	if (e == NULL || e->port->kind != KP_SEM) { *kr = KERN_INVALID_NAME; return (NULL); }
	if (e->port->dead) { *kr = KERN_TERMINATED; return (NULL); }
	return (e->port);
}

/* a thread that waits on a semaphore: semaphore_signal_thread picks one by name */
struct semwait { struct kport *sem; lwpid_t tid; bool chosen; TAILQ_ENTRY(semwait) link; };
static TAILQ_HEAD(, semwait) semwaits = TAILQ_HEAD_INITIALIZER(semwaits);

static int
sem_wait_locked(struct kport *s, int timo)
{
	struct semwait w = { .sem = s, .tid = curthread->td_tid };
	int error = 0;

	s->waiters++;
	TAILQ_INSERT_TAIL(&semwaits, &w, link);
	while (s->count <= 0 && error == 0 && !s->dead && !w.chosen)
		error = sx_sleep(s, &km_sx, PCATCH, "machsem", timo);
	TAILQ_REMOVE(&semwaits, &w, link);
	if (w.chosen) {				/* woken by name: no signal of the count is used up */
		if (s->count > 0)
			wakeup_one(s);
		return (KERN_SUCCESS);
	}
	s->waiters--;
	if (s->dead) return (KERN_TERMINATED);
	if (error == EWOULDBLOCK) return (KERN_OPERATION_TIMED_OUT);
	if (error != 0) return (14);			/* KERN_ABORTED */
	s->count--;
	return (KERN_SUCCESS);
}

static int
darwin_sem_signal(struct thread *td, struct darwin_args *uap)
{
	struct kport *s;
	int kr = KERN_SUCCESS;

	sx_xlock(&km_sx);
	if ((s = sem_of(td, (uint32_t)uap->a[0], &kr)) != NULL) { s->count++; wakeup_one(s); }
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

static int
darwin_sem_signal_all(struct thread *td, struct darwin_args *uap)
{
	struct kport *s;
	int kr = KERN_SUCCESS;

	sx_xlock(&km_sx);
	if ((s = sem_of(td, (uint32_t)uap->a[0], &kr)) != NULL) { s->count += s->waiters; wakeup(s); }
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

/* semaphore_signal_thread_trap (35)(semaphore, thread): the named waiter (null: any), else KERN_NOT_WAITING and the semaphore stays as it was (XNU semaphore_signal_internal) */
static int
darwin_sem_signal_thread(struct thread *td, struct darwin_args *uap)
{
	uint32_t sname = (uint32_t)uap->a[0], tname = (uint32_t)uap->a[1];
	struct ktask *t;
	struct kent *e;
	struct semwait *w;
	struct kport *s;
	lwpid_t tid = 0;
	int kr = KERN_SUCCESS;

	sx_xlock(&km_sx);
	if (tname != 0) {
		e = (t = kt_task(td->td_proc)) != NULL ? ent_by_name(t, tname) : NULL;
		if (e != NULL && e->port->kind == KP_THREAD)
			tid = kport_thread_tid(e->port, td);
		else if (e == NULL && (tname & 0xff) == 0x03 && (tname >> 8) >= PID_MAX)
			tid = (lwpid_t)(tname >> 8);	/* the name libpthread keeps of a thread it made (darwin_thread_port_tid) */
		else
			kr = KERN_INVALID_ARGUMENT;
	}
	if (kr == KERN_SUCCESS && (s = sem_of(td, sname, &kr)) != NULL) {
		TAILQ_FOREACH(w, &semwaits, link)
			if (w->sem == s && !w->chosen && (tid == 0 || w->tid == tid))
				break;
		if (w == NULL)
			kr = KERN_NOT_WAITING;
		else {
			w->chosen = true;
			s->waiters--;
			wakeup(s);
		}
	}
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

/* swtch_pri (59)(priority) and swtch (60): give the processor to another thread that is ready; the answer says whether more are waiting (XNU: thread_should_yield) */
static int
darwin_swtch_trap(struct thread *td, struct darwin_args *uap __unused)
{
	if (!sched_runnable()) {
		td->td_retval[0] = 0;
		return (0);
	}
	sched_relinquish(td);
	td->td_retval[0] = sched_runnable() != 0;
	return (0);
}

/* clock_sleep_trap (62)(clock, sleep_type (0 absolute, 1 relative), sec, nsec, *wakeup_time): the system clock only (the time since boot, as clock_get_time here) */
static int
darwin_clock_sleep_trap(struct thread *td, struct darwin_args *uap)
{
	uint32_t name = (uint32_t)uap->a[0], type = (uint32_t)uap->a[1], out[2];
	int64_t sec = (uint32_t)uap->a[2], nsec = (int32_t)uap->a[3], until, now;
	struct timespec ts;
	struct ktask *t;
	struct kent *e;
	int kr = KERN_SUCCESS, error = 0;

	if (name != 0) {
		sx_xlock(&km_sx);
		if ((t = kt_task(td->td_proc)) == NULL || (e = ent_by_name(t, name)) == NULL || e->port->kind != KP_CLOCK)
			kr = KERN_INVALID_ARGUMENT;
		else if (e->port->kpid != 0)
			kr = KERN_FAILURE;
		sx_xunlock(&km_sx);
	}
	if (kr == KERN_SUCCESS && (nsec < 0 || nsec >= 1000000000 || type > 1))
		kr = KERN_INVALID_VALUE;
	if (kr != KERN_SUCCESS)
		return (kr_ret(td, kr));
	nanouptime(&ts);
	now = (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
	until = sec * 1000000000 + nsec + (type == 1 ? now : 0);
	while (until > now && error == 0) {
		error = pause_sbt("clksl", nstosbt(until - now), 0, C_HARDCLOCK | C_CATCH);
		if (error == EWOULDBLOCK)
			error = 0;
		nanouptime(&ts);
		now = (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
	}
	out[0] = (uint32_t)ts.tv_sec; out[1] = (uint32_t)ts.tv_nsec;
	if (uap->a[4] != 0)
		(void)copyout(out, (void *)uap->a[4], sizeof(out));
	return (kr_ret(td, until > now ? 14 /* KERN_ABORTED */ : KERN_SUCCESS));
}

/* mach_voucher_extract_attr_recipe_trap (72)(voucher, key, *recipe, *size): the user data that the voucher was made with (key 7); no other attribute is kept */
static int
darwin_voucher_extract_trap(struct thread *td, struct darwin_args *uap)
{
	uint32_t name = (uint32_t)uap->a[0], key = (uint32_t)uap->a[1], size = 0, head[4];
	struct ktask *t;
	struct kent *e;
	uint8_t *data = NULL;
	uint32_t len = 0;
	int kr = KERN_SUCCESS;

	if (copyin((void *)uap->a[3], &size, sizeof(size)) != 0)
		return (kr_ret(td, KERN_INVALID_ADDRESS));
	if (size > VOUCHER_RECIPE_MAX)
		return (kr_ret(td, -307 /* MIG_ARRAY_TOO_LARGE */));
	sx_xlock(&km_sx);
	if (name == 0 || (t = kt_task(td->td_proc)) == NULL || (e = ent_by_name(t, name)) == NULL)
		kr = MACH_SEND_INVALID_DEST;
	else if (!e->port->voucher)
		kr = KERN_INVALID_ARGUMENT;
	else if (key == VOUCHER_KEY_USER_DATA && e->port->vch != NULL) {
		len = e->port->vchlen;
		data = malloc(MAX(len, 1), M_DARWIN_IPC, M_WAITOK);
		memcpy(data, e->port->vch, len);
	}
	sx_xunlock(&km_sx);
	if (kr == KERN_SUCCESS) {
		head[0] = key; head[1] = VOUCHER_USER_DATA_STORE; head[2] = 0; head[3] = len;
		if (data == NULL)
			size = 0;
		else if (size < sizeof(head) + len)
			kr = KERN_NO_SPACE;
		else {
			size = sizeof(head) + len;
			if (copyout(head, (void *)uap->a[2], sizeof(head)) != 0 || copyout(data, (char *)uap->a[2] + sizeof(head), len) != 0)
				kr = KERN_INVALID_ADDRESS;
		}
		if (kr == KERN_SUCCESS && copyout(&size, (void *)uap->a[3], sizeof(size)) != 0)
			kr = KERN_INVALID_ADDRESS;
	}
	free(data, M_DARWIN_IPC);
	return (kr_ret(td, kr));
}

static int
darwin_sem_wait(struct thread *td, struct darwin_args *uap)
{
	struct kport *s;
	int kr = KERN_SUCCESS;

	sx_xlock(&km_sx);
	if ((s = sem_of(td, (uint32_t)uap->a[0], &kr)) != NULL)
		kr = sem_wait_locked(s, 0);
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

static int
sem_wait_signal(struct thread *td, uint32_t wname, uint32_t sname, int timo)
{
	struct kport *w, *g;
	int kr = KERN_SUCCESS;

	sx_xlock(&km_sx);
	if ((g = sem_of(td, sname, &kr)) != NULL) { g->count++; wakeup_one(g); }
	if (kr == KERN_SUCCESS && (w = sem_of(td, wname, &kr)) != NULL)
		kr = sem_wait_locked(w, timo);
	sx_xunlock(&km_sx);
	return (kr);
}

static int darwin_sem_wait_signal(struct thread *td, struct darwin_args *uap) { return (kr_ret(td, sem_wait_signal(td, (uint32_t)uap->a[0], (uint32_t)uap->a[1], 0))); }

static int
semtimo(uint32_t sec, int32_t nsec)
{
	int64_t t = (int64_t)sec * hz + nsec / (1000000000 / hz);

	return (t < 1 ? 1 : t > INT_MAX ? INT_MAX : (int)t);
}

static int
darwin_sem_timedwait(struct thread *td, struct darwin_args *uap)		/* (sem, sec, nsec) */
{
	struct kport *s;
	int kr = KERN_SUCCESS;

	sx_xlock(&km_sx);
	if ((s = sem_of(td, (uint32_t)uap->a[0], &kr)) != NULL)
		kr = sem_wait_locked(s, semtimo((uint32_t)uap->a[1], (int32_t)uap->a[2]));
	sx_xunlock(&km_sx);
	return (kr_ret(td, kr));
}

/* kern.darwinator.fast_sleep_ms: when not 0 the relative waits of 1..5 s (sleep(3)) last this many ms.  Made when IOSurface slept 241 s waiting for an IOSurfaceRoot that pearOS did not have; the registry has it now
 * (io_nodes) and IOSurfaceCreate connects at once with 0 (2026-11-28), so the default 0 is the Mac behaviour and the stacks no longer set it.  Debug 2 logs who still sleeps whole seconds. */
int darwin_fast_sleep_ms = 0;
int darwin_realtime = 1;		/* kern.darwinator.realtime */

static int darwin_sem_timedwait_signal(struct thread *td, struct darwin_args *uap) { return (kr_ret(td, sem_wait_signal(td, (uint32_t)uap->a[0], (uint32_t)uap->a[1], semtimo((uint32_t)uap->a[2], (int32_t)uap->a[3])))); }

/* __semwait_signal(cond_sem, mutex_sem, timeout, relative, tv_sec, tv_nsec) (334, 423): what the old pthread condition variables wait with; the error is the value of the call */
int
darwin_semwait_signal(struct thread *td, struct darwin_args *uap)
{
	int timo = 0, kr;
	uint32_t cond = (uint32_t)uap->a[0], mtx = (uint32_t)uap->a[1];

	if ((int)uap->a[2] != 0) {
		int64_t sec = (int64_t)uap->a[4];
		int32_t nsec = (int32_t)uap->a[5];

		if ((int)uap->a[3] != 0 && sec >= 1 && darwin_debug >= 2)	/* who still sleeps whole seconds (the reason for fast_sleep_ms) */
			printf("darwinator: %s[%d]: semwait_signal sleep %jd s\n", td->td_proc->p_comm, td->td_proc->p_pid, (intmax_t)sec);
		if ((int)uap->a[3] != 0 && darwin_fast_sleep_ms > 0 && sec >= 1 && sec <= 5) {	/* a relative sleep(3) */
			nsec = darwin_fast_sleep_ms * 1000000; sec = 0;
		} else if ((int)uap->a[3] == 0) {			/* an absolute time */
			struct timespec now;

			nanotime(&now);
			sec -= now.tv_sec; nsec -= (int32_t)now.tv_nsec;
			if (nsec < 0) { sec--; nsec += 1000000000; }
			if (sec < 0) { sec = 0; nsec = 0; }
		}
		timo = semtimo((uint32_t)sec, nsec);
	}
	if (mtx != 0)
		kr = sem_wait_signal(td, cond, mtx, timo);
	else {
		struct kport *w;

		kr = KERN_SUCCESS;
		sx_xlock(&km_sx);
		if ((w = sem_of(td, cond, &kr)) != NULL)
			kr = sem_wait_locked(w, timo);
		sx_xunlock(&km_sx);
	}
	td->td_retval[0] = 0;
	return (kr == KERN_SUCCESS ? 0 : kr == 49 /* KERN_OPERATION_TIMED_OUT */ ? ETIMEDOUT : kr == 14 /* KERN_ABORTED */ ? EINTR : EINVAL);
}

/* fileport_makeport(fd, *portname) (430) and fileport_makefd(port) (431): an open file as a port, that can be sent in a message */
int
darwin_fileport_makeport(struct thread *td, struct darwin_args *uap)
{
	struct file *fp;
	struct ktask *t;
	struct kport *p;
	struct kent *e;
	uint32_t name = 0;
	int error;

	error = fget(td, (int)uap->a[0], &cap_no_rights, &fp);
	if (error != 0)
		return (error);
	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) == NULL) { sx_xunlock(&km_sx); (void)fdrop(fp, td); return (ENOMEM); }
	p = kp_new(KP_FILE);
	p->fp = fp;
	e = ent_add(t, p, MM_MAKE_SEND);
	p->refs--;
	if (e != NULL) name = e->name; else kp_unref(p);
	sx_xunlock(&km_sx);
	if (e == NULL)
		return (ENOMEM);
	return (copyout(&name, (void *)uap->a[1], sizeof(name)));
}

int
darwin_fileport_makefd(struct thread *td, struct darwin_args *uap)
{
	struct ktask *t;
	struct kent *e;
	struct file *fp = NULL;
	int fd, error;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, (uint32_t)uap->a[0])) != NULL && e->port->kind == KP_FILE && e->port->fp != NULL) {
		fp = e->port->fp;
		if (!fhold(fp)) fp = NULL;
	}
	sx_xunlock(&km_sx);
	if (fp == NULL)
		return (EINVAL);
	error = finstall(td, fp, &fd, 0, NULL);
	(void)fdrop(fp, td);
	if (error == 0)
		td->td_retval[0] = fd;
	return (error);
}

/* ---- messages ---- */

static uint64_t rd64(const uint8_t *b, size_t off) { uint64_t v; memcpy(&v, b + off, 8); return (v); }

/* the sender gives up a right (the lock is held): the kmsg carries it; name 0 is nothing */
static int
right_out(struct ktask *t, uint32_t name, int disp, struct kcarry *c)
{
	struct kent *e;

	c->port = NULL; c->disp = disp;
	if (name == 0 || name == 0xffffffffu)
		return (0);
	if ((e = ent_by_name(t, name)) == NULL)
		return (KERN_INVALID_NAME);
	switch (disp) {
	case MM_MOVE_RECEIVE: if (!e->recv) return (KERN_INVALID_RIGHT); e->recv = false; break;
	case MM_MOVE_SEND: if (e->send < 1) return (KERN_INVALID_RIGHT); e_send(e, -1); break;
	case MM_COPY_SEND: if (e->send < 1) return (KERN_INVALID_RIGHT); break;
	case MM_MAKE_SEND: case MM_MAKE_SEND_ONCE: if (!e->recv) return (KERN_INVALID_RIGHT); if (disp == MM_MAKE_SEND) e->port->mscount++; break;
	case MM_MOVE_SEND_ONCE: if (e->sonce < 1) return (KERN_INVALID_RIGHT); e->sonce--; break;
	default: return (KERN_INVALID_VALUE);
	}
	c->port = e->port; e->port->refs++;
	ent_drop_if_empty(e);
	return (0);
}

/* the receiver gets a right: a name in its table; the reference of the carry moves to the entry */
static uint32_t
right_in(struct ktask *t, struct kcarry *c)
{
	struct kent *e;
	uint32_t name;

	if (c->port == NULL)
		return (0);
	if (c->port->dead && c->disp != MM_MOVE_RECEIVE)
		return (0xffffffffu);				/* MACH_PORT_DEAD */
	if ((e = ent_add(t, c->port, c->disp)) == NULL)
		return (0xffffffffu);
	name = e->name;
	kp_unref(c->port);					/* the entry has its own (a new entry took one; an old entry did not need another) */
	c->port = NULL;
	return (name);
}

static void mig_server(struct thread *td, struct ktask *t, struct kport *dest, struct kmsg *m);
static void bootstrap_server(struct thread *td, struct ktask *t, struct kport *dest, struct kmsg *m);

static int
send_msg(struct thread *td, uint64_t uaddr, uint32_t size, uint32_t option, uint32_t timeout_ms)
{
	struct ktask *t;
	struct kmsg *m;
	struct kent *de;
	struct kport *dp;
	uint32_t bits, rdisp, ldisp, rname, lname, off, i, ndesc;
	uint8_t *d;
	int kr, nd;

	if (size < 24)
		return (MACH_SEND_MSG_TOO_SMALL);
	if (size > MACH_MSG_MAXSIZE)
		return (MACH_SEND_TOO_LARGE);
	m = malloc(sizeof(*m), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	m->maxcarry = KMSG_MAXCARRY;
	m->data = malloc(size, M_DARWIN_IPC, M_WAITOK);
	m->size = size;
	m->spid = is_domroot(td->td_proc->p_pid) ? 1 : td->td_proc->p_pid;
	m->suid = td->td_ucred->cr_uid; m->sgid = td->td_ucred->cr_gid; m->sasid = 100000 + (int32_t)td->td_ucred->cr_ruid;
	d = m->data;
	if (copyin((void *)(uintptr_t)uaddr, d, size) != 0) {
		kmsg_free(m);
		return (KERN_INVALID_ADDRESS);
	}
	bits = rd32(d, 0); rdisp = bits & 0xff; ldisp = (bits >> 8) & 0xff;
	/* The answer of a launchd of a private domain that does not run as root.  libxpc takes the answer from a launchd only when the sender is root and the process 1 (a Mac has no other); a
	 * launchd that an unprivileged user started has the ids of that user, and every check-in in its tree would fail with EINVAL.  Its replies (the send-once right of a request that came to it,
	 * so it can speak to nobody that did not speak to it first) are therefore sent as root, as the process 1.  Nothing else of such a task is changed: it stays that user for every other message and call. */
	if (rdisp == MM_MOVE_SEND_ONCE && is_domroot(td->td_proc->p_pid)) {
		m->suid = 0; m->sgid = 0;
	}
	rname = rd32(d, 8); lname = rd32(d, 12);
	if (rd32(d, 4) > size) { kmsg_free(m); return (MACH_SEND_INVALID_HEADER); }
	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) == NULL) { sx_xunlock(&km_sx); kmsg_free(m); return (KERN_NO_SPACE); }
	if ((de = ent_by_name(t, rname)) == NULL && (rname & 0xff) == 0x03 && (rname >> 8) >= PID_MAX) {
		/* the name of a thread that libpthread has in its TSD, (thread id << 8) | 3 (darwin_thread_kport): the calls on the thread go to it (thread_policy_get, set_state ...); the entry is made on its first use */
		struct thread *other = tdfind((lwpid_t)(rname >> 8), td->td_proc->p_pid);

		if (other != NULL) {
			struct kport *th;

			PROC_UNLOCK(other->td_proc);
			th = kp_new(KP_THREAD);
			th->kp = td->td_proc; th->kpid = (pid_t)(rname >> 8);
			if ((de = ent_add(t, th, MM_MAKE_SEND)) != NULL)
				de->name = rname;
			th->refs--;
		}
	}
	if (de == NULL) { if (darwin_debug >= 1) printf("darwinator: %s[%d]: send to the name %#x: no such name\n", td->td_proc->p_comm, td->td_proc->p_pid, rname); sx_xunlock(&km_sx); kmsg_free(m); return (MACH_SEND_INVALID_DEST); }
	dp = de->port;
	if (dp->dead) { if (darwin_debug >= 1) printf("darwinator: %s[%d]: send to the name %#x: the port is dead\n", td->td_proc->p_comm, td->td_proc->p_pid, rname); sx_xunlock(&km_sx); kmsg_free(m); return (MACH_SEND_INVALID_DEST); }
	/* a send to a port whose queue is full waits for room, as XNU's ipc_mqueue_send does (MACH_SEND_TIMEOUT: up to the timeout, 0 fails at once with MACH_SEND_TIMED_OUT); a message whose destination is a
	 * send-once right always goes in (the replies).  This used to drop the message and return MACH_SEND_NO_BUFFER, which the callers (MIG stubs, CoreAnimation, SkyLight) do not expect: with a slow
	 * wsbridge the transactions of Notification Center (move, order out) were thrown away, the Edit Widgets gallery stayed on the screen and a dragged widget did not follow. */
	if (dp->qn >= MQ_QLIMIT && rdisp != MM_MOVE_SEND_ONCE) {
		int timo = MAX(1, (int)((int64_t)((option & MACH_SEND_TIMEOUT) ? MIN(timeout_ms, MQ_SEND_WAIT_MS) : MQ_SEND_WAIT_MS) * hz / 1000)), werr = 0;
		static int nwait;

		if (nwait++ < 20) printf("darwinator: %s[%d]: message id %#x to the name %#x: the queue of the port is full (%d): %s (%d so far)\n", td->td_proc->p_comm, td->td_proc->p_pid, rd32(d, 20), rname, dp->qn, (option & MACH_SEND_TIMEOUT) && timeout_ms == 0 ? "timed out" : "waits", nwait);
		dp->refs++;
		while (dp->qn >= MQ_QLIMIT && !dp->dead && werr == 0) {
			if ((option & MACH_SEND_TIMEOUT) && timeout_ms == 0) { werr = EWOULDBLOCK; break; }
			werr = sx_sleep(&dp->q, &km_sx, PCATCH, "machsnd", timo);
		}
		de = ent_by_name(t, rname);
		if (werr != 0 || dp->dead || de == NULL || de->port != dp || dp->qn >= MQ_QLIMIT) {
			kr = werr == EWOULDBLOCK ? MACH_SEND_TIMED_OUT : (werr == EINTR || werr == ERESTART) ? MACH_SEND_INTERRUPTED : (dp->dead || de == NULL || de->port != dp) ? MACH_SEND_INVALID_DEST : MACH_SEND_TIMED_OUT;
			kp_unref(dp); sx_xunlock(&km_sx); kmsg_free(m); return (kr);
		}
		kp_unref(dp);
	}
	/* the destination right is used up (or only looked at) */
	switch (rdisp) {
	case MM_COPY_SEND: if (de->send < 1 && !de->recv) goto bad_right; break;
	case MM_MOVE_SEND: if (de->send < 1) goto bad_right; e_send(de, -1); break;
	case MM_MAKE_SEND: case MM_MAKE_SEND_ONCE: if (!de->recv) goto bad_right; if (rdisp == MM_MAKE_SEND) de->port->mscount++; break;
	case MM_MOVE_SEND_ONCE: if (de->sonce < 1) goto bad_right; de->sonce--; break;
	default: goto bad_right;
	}
	dp->refs++;
	ent_drop_if_empty(de);
	/* the reply right */
	if (lname != 0 && ldisp != 0 && (kr = right_out(t, lname, (int)ldisp, &m->reply)) != 0) {
		kp_unref(dp); sx_xunlock(&km_sx); kmsg_free(m); return (MACH_SEND_INVALID_RIGHT);
	}
	/* the body */
	if (bits & MACH_MSGH_BITS_COMPLEX) {
		if (size < 28) { kp_unref(dp); sx_xunlock(&km_sx); kmsg_free(m); return (MACH_SEND_MSG_TOO_SMALL); }
		ndesc = rd32(d, 24); off = 28;
		if (ndesc > (size - 28) / 12 || ndesc > KMSG_MAXCARRY_BIG) goto bad_data;
		if (ndesc > KMSG_MAXCARRY) {			/* more rights than the table of a message holds: the same message in a longer allocation */
			struct kmsg *bm = malloc(sizeof(*bm) + (ndesc - KMSG_MAXCARRY) * sizeof(struct kcarry), M_DARWIN_IPC, M_WAITOK | M_ZERO);

			memcpy(bm, m, sizeof(*m));
			bm->maxcarry = (int)ndesc;
			free(m, M_DARWIN_IPC);
			m = bm;
		}
		for (i = 0; i < ndesc; i++) {
			uint8_t type;

			if (off + 12 > size) goto bad_data;
			type = d[off + 11];
			if (type == 0) {					/* a port */
				if (m->ncarry >= m->maxcarry) goto bad_data;
				if ((kr = right_out(t, rd32(d, off), d[off + 10], &m->carry[m->ncarry])) != 0) { kp_unref(dp); sx_xunlock(&km_sx); m->ncarry++; kmsg_free(m); return (MACH_SEND_INVALID_RIGHT); }
				m->carry[m->ncarry].nameoff = off;
				m->ncarry++;
				off += 12;
			} else if (type == 1 || type == 3) {			/* out of line memory */
				uint64_t addr; uint32_t sz;
				struct kool *o;

				if (off + 16 > size || m->nool == 32) goto bad_data;
				addr = rd64(d, off); sz = rd32(d, off + 12);
				o = &m->ool[m->nool];
				o->type = 1; o->off = off; o->size = sz;
				if (sz > MACH_OOL_MAXSIZE) goto bad_data;
				o->data = malloc(MAX(sz, 1), M_DARWIN_IPC, M_WAITOK);
				m->nool++;
				if (sz > 0 && copyin((void *)(uintptr_t)addr, o->data, sz) != 0) goto bad_data;
				if (d[off + 8] && sz > 0) { struct munmap_args ma = { .addr = (void *)(uintptr_t)addr, .len = sz }; (void)sys_munmap(td, &ma); }
				off += 16;
			} else if (type == 2) {					/* out of line array of ports */
				uint64_t addr; uint32_t cnt, j; struct kool *o; uint32_t *names;

				if (off + 16 > size || m->nool == 32) goto bad_data;
				addr = rd64(d, off); cnt = rd32(d, off + 12);
				if (cnt > 64) goto bad_data;
				o = &m->ool[m->nool];
				o->type = 2; o->off = off; o->disp = d[off + 10]; o->count = 0;
				o->ports = malloc(MAX(cnt, 1) * sizeof(*o->ports), M_DARWIN_IPC, M_WAITOK | M_ZERO);
				m->nool++;
				names = malloc(MAX(cnt, 1) * 4, M_DARWIN_IPC, M_WAITOK);
				if (cnt > 0 && copyin((void *)(uintptr_t)addr, names, cnt * 4) != 0) { free(names, M_DARWIN_IPC); goto bad_data; }
				for (j = 0; j < cnt; j++) {
					struct kcarry c;

					if (right_out(t, names[j], o->disp, &c) != 0) { free(names, M_DARWIN_IPC); goto bad_data; }
					o->ports[j] = c.port;			/* NULL for the null name */
					o->count = j + 1;
				}
				free(names, M_DARWIN_IPC);
				off += 16;
			} else
				goto bad_data;
		}
	}
	nd = dp->kind;
	if (darwin_debug >= 2) {
		int ci;

		for (ci = 0; ci < m->ncarry; ci++)
			printf("darwinator: %s[%d]: message id %#x carries port %p kind %d (disposition %d)\n", td->td_proc->p_comm, td->td_proc->p_pid, rd32(d, 20), m->carry[ci].port, m->carry[ci].port ? m->carry[ci].port->kind : -1, m->carry[ci].disp);
	}
	if (darwin_debug >= 2) {
		int inset;
		pid_t rpid = port_receiver_pid(dp, &inset);

		printf("darwinator: %s[%d]: message id %#x to name %#x (port %p kind %d, %d queued, receiver pid %d%s)\n", td->td_proc->p_comm, td->td_proc->p_pid, rd32(d, 20), rname, dp, nd, dp->qn, (int)rpid, inset ? " in a set" : "");
	}
	if (nd == KP_BOOTSTRAP) {					/* the bootstrap port: the kernel answers as a launchd that has no services */
		bootstrap_server(td, t, dp, m);
		kp_unref(dp);
		sx_xunlock(&km_sx);
		kmsg_free(m);
		return (KERN_SUCCESS);
	}
	if (nd != KP_PORT) {						/* the kernel answers for the task and host ports */
		mig_server(td, t, dp, m);
		kp_unref(dp);
		sx_xunlock(&km_sx);
		kmsg_free(m);
		return (KERN_SUCCESS);
	}
	if (dp->qn >= 64) {
		static int nfull;			/* the sender gets MACH_SEND_NO_BUFFER and mostly ignores it: say so (the first ones, then every 256th) */
		if (nfull++ < 50 || (nfull & 255) == 0) printf("darwinator: %s[%d]: message id %#x to the name %#x: the queue of the port is full (%d), the message is dropped (%d so far)\n", td->td_proc->p_comm, td->td_proc->p_pid, rd32(d, 20), rname, dp->qn, nfull);
		kp_unref(dp); sx_xunlock(&km_sx); kmsg_free(m); return (MACH_SEND_NO_BUFFER);
	}
	MQ_ENQ(&dp->q, m);
	dp->qn++; kq_post(dp);
	wakeup(dp);
	if (dp->set != NULL)
		wakeup(dp->set);
	{ int xi; for (xi = 0; xi < NXSET; xi++) if (dp->xset[xi] != NULL) wakeup(dp->xset[xi]); }
	kp_unref(dp);						/* the queue does not hold the port: the receive right does */
	sx_xunlock(&km_sx);
	return (KERN_SUCCESS);
bad_right:
	sx_xunlock(&km_sx);
	kmsg_free(m);
	return (MACH_SEND_INVALID_RIGHT);
bad_data:
	{
		static int nbad;			/* a message that the kernel cannot take (more than KMSG_MAXCARRY_BIG ports, 32 out-of-line areas, a bad right or area): the sender sees MACH_SEND_INVALID_DATA, the receiver never gets it */
		if (nbad++ < 50 || (nbad & 255) == 0) printf("darwinator: %s[%d]: message id %#x to the name %#x: invalid data (%d port descriptors, %d out-of-line, %u bytes), the message is dropped (%d so far)\n", td->td_proc->p_comm, td->td_proc->p_pid, rd32(d, 20), rname, m->ncarry, m->nool, size, nbad);
	}
	kp_unref(dp);
	sx_xunlock(&km_sx);
	kmsg_free(m);
	return (MACH_SEND_INVALID_DATA);
}

static int
user_alloc(struct thread *td, size_t len, uint64_t *addr)
{
	struct mmap_args ma = { .addr = NULL, .len = len, .prot = PROT_READ | PROT_WRITE, .flags = MAP_ANON | MAP_PRIVATE, .fd = -1, .pos = 0 };
	int error = sys_mmap(td, &ma);

	if (error == 0)
		*addr = (uint64_t)td->td_retval[0];
	return (error);
}

/*
 * mach_vm_remap with copy == FALSE: on XNU the pages of the source are the same pages at the new address (a write through one address is seen through the other).  AttributeGraph
 * (SwiftUI's graph) grows its node table that way: it maps a bigger region, remaps the old pages into its start and keeps using pointers into the OLD region for the update that
 * is running; with a copy of the pages the flag that a rule sets through the new address (its value is set) was never seen through the old one ("attribute failed to set an initial
 * value" and an abort in the Finder one window in two).  Here the object behind an anonymous writable source is mapped at the target as a second, shared mapping (the way a memory
 * entry is mapped).  Returns EOPNOTSUPP when the source is not plain anonymous memory in one entry (the caller then copies the pages, as before).
 */
static int
vm_remap_share(struct vm_map *map, vm_offset_t src, vm_size_t size, uint32_t flags, uint64_t *addrp, int *protp, int *maxprotp)
{
	struct piece { vm_object_t obj; vm_ooffset_t off; vm_size_t len; } *pc;
	vm_map_t lm;
	vm_map_entry_t le, e;
	vm_object_t lo;
	vm_pindex_t lpi;
	vm_prot_t lpr, prot = VM_PROT_ALL, maxprot = VM_PROT_ALL;
	boolean_t lw;
	vm_offset_t a = src, va, at;
	int np = 0, maxp = (int)MIN(atop(size), 65536), i, rv, error = 0;

	if (size == 0 || atop(size) > 65536)
		return (EOPNOTSUPP);
	pc = mallocarray(maxp, sizeof(*pc), M_DARWIN_IPC, M_WAITOK);
	/* a source may be in several entries (AttributeGraph's second growth: the start of its region is the first remap's shared object, the rest is anonymous memory): one piece per entry */
	while (a < src + size) {
		/* memory that was allocated but never touched has no object, and a private anonymous mapping is copy-on-write until its first write: a write lookup gives the entry the one object that
		 * the owner keeps writing to from here on (the memory entries of mach_make_memory_entry do the same) */
		lm = map;
		if (np == maxp || vm_map_lookup(&lm, a, VM_PROT_READ | VM_PROT_WRITE, &le, &lo, &lpi, &lpr, &lw) != KERN_SUCCESS) { error = EOPNOTSUPP; break; }
		vm_map_lookup_done(lm, le);
		vm_map_lock_read(map);
		if (!vm_map_lookup_entry(map, a, &e) || (e->eflags & (MAP_ENTRY_IS_SUB_MAP | MAP_ENTRY_NEEDS_COPY)) != 0 || e->object.vm_object == NULL ||
		    (e->protection & VM_PROT_WRITE) == 0 ||
		    (e->object.vm_object->type != OBJT_DEFAULT && e->object.vm_object->type != OBJT_SWAP)) {
			vm_map_unlock_read(map);
			error = EOPNOTSUPP;
			break;
		}
		pc[np].obj = e->object.vm_object;
		vm_object_reference(pc[np].obj);
		VM_OBJECT_WLOCK(pc[np].obj);			/* no longer private to one mapping */
		vm_object_clear_flag(pc[np].obj, OBJ_ONEMAPPING);
		VM_OBJECT_WUNLOCK(pc[np].obj);
		pc[np].off = e->offset + (a - e->start);
		pc[np].len = MIN(e->end, src + size) - a;
		prot &= e->protection & VM_PROT_ALL;
		maxprot &= e->max_protection & VM_PROT_ALL;
		vm_map_unlock_read(map);
		a += pc[np].len;
		np++;
	}
	if (error != 0 || np == 0) {
		for (i = 0; i < np; i++)
			vm_object_deallocate(pc[i].obj);
		free(pc, M_DARWIN_IPC);
		if (darwin_debug >= 1)
			printf("darwinator: vm_remap sharing refused at %#lx (piece %d, error %d)\n", (u_long)a, np, error);
		return (error != 0 ? error : EOPNOTSUPP);
	}
	if ((flags & 1) != 0) {				/* VM_FLAGS_ANYWHERE: room above the 4 GB of the zero page of a Mach-O program, as mach_vm_map does; the pieces then replace it */
		va = 0x200000000ULL;
		rv = vm_map_find(map, NULL, 0, &va, size, 0, VMFS_ANY_SPACE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_ALL, 0);
		if (rv != KERN_SUCCESS) {
			for (i = 0; i < np; i++)
				vm_object_deallocate(pc[i].obj);
			free(pc, M_DARWIN_IPC);
			return (rv == KERN_NO_SPACE ? ENOMEM : EINVAL);
		}
	} else						/* fixed: whatever is mapped there (VM_FLAGS_OVERWRITE: AttributeGraph's bigger region) is replaced */
		va = (vm_offset_t)*addrp;
	for (at = va, i = 0; i < np; i++) {
		rv = vm_map_fixed(map, pc[i].obj, pc[i].off, at, pc[i].len, prot, maxprot, MAP_INHERIT_SHARE);	/* takes over the reference */
		if (rv != KERN_SUCCESS) {
			for (; i < np; i++)
				vm_object_deallocate(pc[i].obj);
			free(pc, M_DARWIN_IPC);
			return (rv == KERN_NO_SPACE ? ENOMEM : EINVAL);
		}
		at += pc[i].len;
	}
	free(pc, M_DARWIN_IPC);
	*addrp = va;
	*protp = prot;
	*maxprotp = maxprot;
	return (0);
}

/* the size of the trailer that the options of a receive ask for: the type and size, the sequence number, the sender, the audit token, the context */
static uint32_t
trailer_size(uint32_t option)
{
	uint32_t el = (option >> 24) & 0xf;

	return (el == 0 ? 8 : el == 1 ? 12 : el == 2 ? 20 : el == 3 ? 52 : el == 4 ? 60 : el == 5 || el == 7 ? 64 : 68);	/* 4 context, 5 and 7 the filter policy id (msgh_ad), the others the labels too */
}

static int
recv_msg_sz(struct thread *td, uint64_t uaddr, uint32_t option, uint32_t rsize, uint32_t rname, uint32_t timeout_ms, uint32_t *msgsz)
{
	struct ktask *t;
	struct kent *e;
	struct kport *rp, *srcp = NULL;
	uint32_t setname = rname;
	struct kmsg *m;
	int timo = (option & MACH_RCV_TIMEOUT) ? MAX(1, (int)((int64_t)timeout_ms * hz / 1000)) : 0, error = 0, i;
	uint8_t *d;
	uint32_t bits, ldisp0;
	uint64_t ctxv = 0;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) == NULL || (e = ent_by_name(t, rname)) == NULL || !e->recv) {
		sx_xunlock(&km_sx);
		return (MACH_RCV_INVALID_NAME);
	}
	rp = e->port; rp->refs++;
	rp->waiters++;
	for (;;) {
		struct kport *src = rp;

		if (rp->kind == KP_SET) {			/* a set: the first member that has a message */
			int k;

			uint64_t best = 0;

			src = NULL;
			for (k = 0; k < KE_CNT(t); k++)
				if (KENT(t, k)->used && pset_has(KENT(t, k)->port, rp) && !TAILQ_EMPTY(&KENT(t, k)->port->q)) {
					uint64_t sq = TAILQ_FIRST(&KENT(t, k)->port->q)->seq;

					if (src == NULL || sq < best) { src = KENT(t, k)->port; rname = KENT(t, k)->name; best = sq; }
				}
		}
		/* a killed process takes no more messages (XNU aborts its waits at once): the message stays on the port, which may go back to launchd (receive_gone) for the next instance */
		if (killed(td))
			error = EINTR;
		else if (src != NULL && (m = TAILQ_FIRST(&src->q)) != NULL) { srcp = src; break; }
		m = NULL;
		if (error != 0 || rp->dead)
			break;
		if (darwin_debug >= 2 && timo == 0 && (rname < 0x4000) && !(rp->kind == KP_SET))
			printf("darwinator: %s[%d] tid %d: receive blocks on %#x (kind %d)\n", td->td_proc->p_comm, td->td_proc->p_pid, td->td_tid, rname, rp->kind);
		error = sx_sleep(rp, &km_sx, PCATCH, "machmsg", timo);
		if ((e = ent_by_name(t, setname)) == NULL || !e->recv || e->port != rp)
			error = EINVAL;
	}
	rp->waiters--;
	if (m == NULL) {
		kp_unref(rp);
		sx_xunlock(&km_sx);
		return (error == EWOULDBLOCK ? MACH_RCV_TIMED_OUT : error == EINTR || error == ERESTART ? 0x10004005 /* MACH_RCV_INTERRUPTED */ : MACH_RCV_INVALID_NAME);
	}
	if (((m->size + 3) & ~3u) + trailer_size(option) > rsize) {		/* the message and its trailer have to fit, as in XNU (the receiver tries again with a bigger buffer when it asked for MACH_RCV_LARGE) */
		if (msgsz != NULL)
			*msgsz = ((m->size + 3) & ~3u) + trailer_size(option);
		if ((option & 0x4) != 0 && uaddr != 0) {		/* MACH_RCV_LARGE: the size of the message goes into the header of the buffer (msgh_size), so that the receiver can try again with a buffer that fits */
			uint32_t need = m->size;

			(void)copyout(&need, (void *)(uaddr + 4), sizeof(need));
		} else {					/* no MACH_RCV_LARGE: XNU takes the message off the queue and destroys it (ipc_mqueue_select_on_thread dequeues it, then the receive fails); left queued, it would block the port (and a set: every port behind it) for ever */
			int xi;

			TAILQ_REMOVE(&srcp->q, m, link);
			srcp->qn--; wakeup(&srcp->q);
			if (srcp->set != NULL && srcp->set->qn > 0)
				srcp->set->qn--;
			for (xi = 0; xi < NXSET; xi++) if (srcp->xset[xi] != NULL && srcp->xset[xi]->qn > 0) srcp->xset[xi]->qn--;
			kmsg_free(m);
		}
		kp_unref(rp);
		sx_xunlock(&km_sx);
		return (MACH_RCV_TOO_LARGE);
	}
	TAILQ_REMOVE(&srcp->q, m, link);
	ctxv = srcp->context;
	srcp->qn--; wakeup(&srcp->q);
	if (srcp->set != NULL && srcp->set->qn > 0)
		srcp->set->qn--;
	{ int xi; for (xi = 0; xi < NXSET; xi++) if (srcp->xset[xi] != NULL && srcp->xset[xi]->qn > 0) srcp->xset[xi]->qn--; }
	d = m->data;
	/* the header as the receiver sees it: the reply right as the remote port, the destination as the local port */
	bits = rd32(d, 0);
	ldisp0 = (bits >> 8) & 0xff;
	{
		uint32_t rdisp0 = bits & 0xff;
		uint32_t reply = right_in(t, &m->reply);
		uint32_t newr = ldisp0 == MM_MAKE_SEND_ONCE || ldisp0 == MM_MOVE_SEND_ONCE ? MM_MOVE_SEND_ONCE : MM_MOVE_SEND;
		uint32_t newl = rdisp0 == MM_MAKE_SEND_ONCE || rdisp0 == MM_MOVE_SEND_ONCE ? MM_MOVE_SEND_ONCE : MM_MOVE_SEND;

		wr32(d, 0, (reply != 0 ? newr : 0) | (newl << 8) | (bits & MACH_MSGH_BITS_COMPLEX));
		wr32(d, 8, reply);
		wr32(d, 12, rname);
	}
	for (i = 0; i < m->ncarry; i++) {
		int disp = m->carry[i].disp;
		uint32_t off = m->carry[i].nameoff, name;

		name = right_in(t, &m->carry[i]);
		if (darwin_debug >= 2)
			printf("darwinator: %s[%d]: received a port %p with disposition %d as the name %#x\n", td->td_proc->p_comm, td->td_proc->p_pid, m->carry[i].port, disp, name);
		wr32(d, off, name);
		d[off + 10] = disp == MM_MOVE_RECEIVE ? 16 : (disp == MM_MOVE_SEND_ONCE || disp == MM_MAKE_SEND_ONCE) ? 18 : 17;
	}
	m->ncarry = 0;
	kp_unref(rp);
	sx_xunlock(&km_sx);
	for (i = 0; i < m->nool; i++) {		/* out of line data: memory in the receiver */
		struct kool *o = &m->ool[i];
		uint64_t addr = 0;
		size_t len = o->type == 1 ? o->size : (size_t)o->count * 4;

		if (len > 0 && user_alloc(td, round_page(len), &addr) == 0) {
			if (o->type == 1)
				(void)copyout(o->data, (void *)(uintptr_t)addr, len);
			else {
				uint32_t j, *names = malloc(MAX(o->count, 1) * 4, M_DARWIN_IPC, M_WAITOK | M_ZERO);
				struct kcarry c;

				sx_xlock(&km_sx);
				for (j = 0; j < o->count; j++) { c.port = o->ports[j]; c.disp = o->disp; names[j] = right_in(t, &c); o->ports[j] = NULL; }
				sx_xunlock(&km_sx);
				(void)copyout(names, (void *)(uintptr_t)addr, o->count * 4);
				free(names, M_DARWIN_IPC);
			}
		}
		memcpy(d + o->off, &addr, 8);
		d[o->off + 8] = 0;			/* deallocate: the receiver owns the memory */
		if (o->type == 2) d[o->off + 10] = o->disp == MM_MOVE_SEND_ONCE || o->disp == MM_MAKE_SEND_ONCE ? 18 : 17;
	}
	error = copyout(d, (void *)(uintptr_t)uaddr, m->size);
	if (error == 0) {		/* the trailer: the elements that the receiver asked for (the type and the size; the sequence number; the sender; the audit token), as far as the buffer goes */
		uint32_t tsize = trailer_size(option), at = (m->size + 3) & ~3u, tr[17] = { 0 };

		if (msgsz != NULL)
			*msgsz = at + tsize;
		tr[0] = 0; tr[1] = tsize; tr[2] = 0;
		tr[3] = m->suid; tr[4] = m->sgid;				/* the security token */
		tr[5] = darwin_auid_of_asid(m->sasid); tr[6] = m->suid; tr[7] = m->sgid; tr[8] = m->suid; tr[9] = m->sgid;	/* auid euid egid ruid rgid, as TASK_AUDIT_TOKEN gives them */
		tr[10] = m->spid; tr[11] = m->sasid; tr[12] = darwin_cs_pidversion(m->spid);	/* pid asid pidversion (as in the token of the task); the asid is the session of getaudit_addr (it was the pid: launchservicesd stand-ins handed it out as LSSessionID and the window server got a wrong session in CreateApplication) */
		if (m->spid == 0)			/* the kernel's audit token is all zeros (KERNEL_AUDIT_TOKEN): filecoordinationd refuses an upcall with any other */
			memset(&tr[5], 0, 8 * sizeof(tr[0]));
		tr[13] = (uint32_t)ctxv; tr[14] = (uint32_t)(ctxv >> 32);	/* the context of the port (the trailer of 60 bytes) */
		if (darwin_debug >= 2)
			printf("darwinator: %s[%d]: received id %#x, size %u, option %#x, buffer %u: trailer %u bytes (sender pid %d)%s\n", td->td_proc->p_comm, td->td_proc->p_pid, rd32(d, 20), m->size, option, rsize, tsize, m->spid, at + tsize <= rsize ? "" : " DOES NOT FIT");
		if (darwin_debug >= 2 && rd32(d, 20) >= 0x2700 && rd32(d, 20) < 0x2900) {		/* the requests and replies of coreservicesd: the words of the message */
			uint32_t w;

			printf("darwinator:   body of %#x:", rd32(d, 20));
			for (w = 24; w + 4 <= m->size && w < 24 + 4 * 24; w += 4) printf(" %08x", rd32(d, w));
			printf("\n");
		}
		if (at + tsize <= rsize)
			(void)copyout(tr, (void *)(uintptr_t)(uaddr + at), tsize);
	}
	sx_xlock(&km_sx);
	for (i = 0; i < m->nool; i++) {			/* the memory was copied out; the ports of the arrays were handed out (o->ports[j] = NULL above), their array and the data go */
		if (m->ool[i].data != NULL) { free(m->ool[i].data, M_DARWIN_IPC); m->ool[i].data = NULL; }
		if (m->ool[i].ports != NULL) { free(m->ool[i].ports, M_DARWIN_IPC); m->ool[i].ports = NULL; }
	}
	m->nool = 0;
	kmsg_free(m);
	sx_xunlock(&km_sx);
	return (error != 0 ? KERN_INVALID_ADDRESS : KERN_SUCCESS);
}

static int
recv_msg(struct thread *td, uint64_t uaddr, uint32_t option, uint32_t rsize, uint32_t rname, uint32_t timeout_ms)
{
	return (recv_msg_sz(td, uaddr, option, rsize, rname, timeout_ms, NULL));
}

static int darwin_mach_msg(struct thread *td, struct darwin_args *uap);

/* the receive that goes with an event of EVFILT_MACHPORT (with MACH_RCV_MSG in the options): the message of the port into the buffer, without waiting */
int
darwin_mach_event_receive(struct thread *td, uint32_t name, uint32_t option, uint64_t buf, uint32_t bufsize, uint32_t *msgsize)
{
	if (darwin_debug >= 2)
		printf("darwinator: %s[%d]: event receive on %#x, option %#x, buffer %#lx (%u)\n", td->td_proc->p_comm, td->td_proc->p_pid, name, option, (u_long)buf, bufsize);
	{
		int rc = (int)recv_msg_sz(td, buf, (option & ~0x100u) | MACH_RCV_TIMEOUT, bufsize, name, 0, msgsize);

		if (rc == 0) {		/* a trace of the fence messages of the CoreAnimation render server ('cfmr', 'gflr') that a client takes from a port with the kevent receive */
			uint32_t hdr[6];

			if (copyin((void *)(uintptr_t)buf, hdr, sizeof(hdr)) == 0 && (hdr[5] == 0x726d6663 || hdr[5] == 0x726c6667))
				printf("darwinator: %s[%d]: fence message %#x received on %#x (size %u)\n", td->td_proc->p_comm, td->td_proc->p_pid, hdr[5], name, hdr[1]);
		}
		return (rc);
	}
}


/*
 * mach_msg2_trap (47), the trap that libsyscall uses since macOS 12: (data, options, bits | send_size << 32, remote | local << 32, voucher | id << 32,
 * descriptor count | rcv_name << 32, rcv_size | priority << 32, timeout) (checked with the requests of dyld: bits 0x1513, send_size 40, id 200).  The header comes in registers and the message is in memory at data; here the header is written
 * to the memory (it is the same values) and the classic path does the rest.  The vector form (options bit 32: data points to two vectors) uses the first vector.
 */
static int
darwin_mach_msg2(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args ua;
	uint64_t data = uap->a[0], opt = uap->a[1], rcv_addr = 0;
	uint32_t send_size = (uint32_t)(uap->a[2] >> 32), rcv_size = (uint32_t)uap->a[6];
	uint32_t hdr[6];
	int error;

	if (opt & (1ULL << 32)) {			/* MACH64_MSG_VECTOR: { data, rcv_addr, send_size, rcv_size } x 2 */
		uint64_t vec[3];

		error = copyin((void *)data, vec, sizeof(vec));
		if (error != 0)
			return (kr_ret(td, KERN_INVALID_ADDRESS));
		data = vec[0]; rcv_addr = vec[1];
		send_size = (uint32_t)vec[2]; rcv_size = (uint32_t)(vec[2] >> 32);
		(void)rcv_addr;
	}
	if (opt & 1) {					/* MACH_SEND_MSG: the header is in the registers */
		hdr[0] = (uint32_t)uap->a[2]; hdr[1] = send_size;
		hdr[2] = (uint32_t)uap->a[3]; hdr[3] = (uint32_t)(uap->a[3] >> 32);
		hdr[4] = (uint32_t)uap->a[4]; hdr[5] = (uint32_t)(uap->a[4] >> 32);
		if (send_size >= sizeof(hdr) && copyout(hdr, (void *)data, sizeof(hdr)) != 0)
			return (kr_ret(td, KERN_INVALID_ADDRESS));
	}
	memset(&ua, 0, sizeof(ua));
	ua.a[0] = data;
	ua.a[1] = (uint32_t)opt;
	ua.a[2] = send_size;
	ua.a[3] = rcv_size;
	ua.a[4] = (uint32_t)(uap->a[5] >> 32);		/* the receive name */
	ua.a[5] = (uint32_t)uap->a[7];			/* the timeout (ms) */
	ua.a[6] = 0;
	error = darwin_mach_msg(td, &ua);
	if (darwin_debug >= 1 && td->td_retval[0] != 0 && (opt & 1) != 0)
		printf("darwinator: %s[%d]: mach_msg send failed: kr %#lx, options %#lx, remote name %#x, id %#x, send_size %u, rcv_size %u\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)td->td_retval[0], (u_long)opt, hdr[3], hdr[5], send_size, rcv_size);
	if (darwin_debug >= 2)
		printf("darwinator: mach_msg2: options %#lx send_size %u rcv_size %u rcv_name %#x timeout %lu bits %#lx remote_local %#lx voucher_id %#lx -> kr %#lx\n", (u_long)opt, send_size, rcv_size,
		    (uint32_t)(uap->a[5] >> 32), (u_long)uap->a[7], (u_long)(uap->a[2] & 0xffffffff), (u_long)uap->a[3], (u_long)uap->a[4], (u_long)td->td_retval[0]);
	if (darwin_debug >= 2 && (opt & 2) && td->td_retval[0] == 0) {		/* the reply, as it is in the memory of the program */
		uint32_t w[26];

		memset(w, 0, sizeof(w));
		if (copyin((void *)data, w, sizeof(w)) == 0)
			printf("darwinator: reply: %08x %08x %08x %08x %08x %08x | %08x %08x %08x %08x | %08x %08x %08x %08x %08x %08x %08x\n", w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15], w[16]);
	}
	return (error);
}

static int
darwin_mach_msg(struct thread *td, struct darwin_args *uap)	/* (msg, option, send_size, rcv_size, rcv_name, timeout, notify) */
{
	uint32_t option = (uint32_t)uap->a[1], kr = KERN_SUCCESS;

	if (option & MACH_SEND_MSG)
		kr = (uint32_t)send_msg(td, uap->a[0], (uint32_t)uap->a[2], option, (uint32_t)uap->a[5]);
	if (darwin_debug >= 2 && kr != KERN_SUCCESS)
		printf("darwinator: mach_msg: the send failed: %#x\n", kr);
	if (kr == KERN_SUCCESS && (option & MACH_RCV_MSG))
		kr = (uint32_t)recv_msg(td, uap->a[0], option, (uint32_t)uap->a[3], (uint32_t)uap->a[4], (uint32_t)uap->a[5]);
	if (darwin_debug >= 2 && kr != KERN_SUCCESS)
		printf("darwinator: mach_msg: failed: %#x\n", kr);
	td->td_retval[0] = kr;
	return (0);
}

/* ---- the MIG routines of the task port ---- */

/* a reply into the reply port of the request (the lock is held): err != 0 is a mig_reply_error_t, else the caller gives the body */
static void
mig_reply(struct ktask *t, struct kmsg *req, int id, int kr, struct kport *give, uint8_t *body, size_t bodylen, struct kport **oolports, uint32_t oolcount)
{
	struct kmsg *r;
	struct kport *rp;
	size_t size;
	uint8_t *d;

	if (req->reply.port == NULL || req->reply.port->dead)
		return;
	rp = req->reply.port;
	size = give != NULL ? 40 : oolports != NULL ? 56 : 36 + bodylen;
	if (kr != 0) { give = NULL; oolports = NULL; size = 36; }
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = d = malloc(size, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->size = size;
	wr32(d, 4, size);
	wr32(d, 20, id + 100);			/* the reply has the id of the request plus 100 */
	if (give != NULL) {
		wr32(d, 0, MACH_MSGH_BITS_COMPLEX | (MM_MOVE_SEND_ONCE));
		wr32(d, 24, 1);
		r->carry[0].port = give; give->refs++; r->carry[0].disp = MM_MOVE_SEND; r->carry[0].nameoff = 28;
		r->ncarry = 1;
		d[28 + 10] = MM_MOVE_SEND; d[28 + 11] = 0;
	} else if (oolports != NULL) {
		struct kool *o = &r->ool[0];
		uint32_t j;

		wr32(d, 0, MACH_MSGH_BITS_COMPLEX | (MM_MOVE_SEND_ONCE));
		wr32(d, 24, 1);
		o->type = 2; o->off = 28; o->disp = MM_MOVE_SEND; o->count = oolcount;
		o->ports = malloc(MAX(oolcount, 1) * sizeof(*o->ports), M_DARWIN_IPC, M_WAITOK | M_ZERO);
		for (j = 0; j < oolcount; j++) { o->ports[j] = oolports[j]; if (oolports[j] != NULL) oolports[j]->refs++; }
		r->nool = 1;
		d[28 + 11] = 2; wr32(d, 28 + 12, oolcount);
		wr32(d, 44 + 4, 0); wr32(d, size - 4, oolcount);
	} else {
		wr32(d, 0, MM_MOVE_SEND_ONCE);
		wr32(d, size - 4 - bodylen, (uint32_t)kr);
		if (bodylen > 0) memcpy(d + size - bodylen, body, bodylen);
	}
	if (give == NULL && oolports == NULL)
		wr32(d, 32, (uint32_t)kr);
	MQ_ENQ(&rp->q, r);
	rp->qn++; kq_post(rp);
	mq_wake(rp);
	(void)t;
}


/*
 * The host special ports (osfmk/mach/host_special_ports.h): the ones a daemon registers through launchd's HostSpecialPort key.  The kernel's own (below
 * HOST_MAX_SPECIAL_KERNEL_PORT = 7) are not set this way.  Root only, as the host privilege port of XNU.  The table holds a reference on each port.
 */
#define	HOST_SPECIAL_MIN	8
#define	HOST_SPECIAL_MAX	38
#define	HOST_FILECOORDINATIOND	30
static struct kport *host_ports[HOST_SPECIAL_MAX];

static void
host_special(struct thread *td, struct ktask *t, struct kport *dest, struct kmsg *m, int id)
{
	const uint8_t *d = m->data;
	bool set = id == 413;
	int which = set ? (m->size >= 52 ? (int)rd32(d, 48) : -1) : (m->size >= 40 ? (int)rd32(d, 36) : -1);

	if (td->td_ucred->cr_uid != 0 || which < HOST_SPECIAL_MIN || which >= HOST_SPECIAL_MAX) {
		mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0);
		return;
	}
	if (set) {
		struct kport *np = m->ncarry ? m->carry[0].port : NULL;

		if (np != NULL)
			np->refs++;
		kp_unref(host_ports[which]);
		host_ports[which] = np;
		mig_reply(t, m, id, 0, NULL, NULL, 0, NULL, 0);
		return;
	}
	if (host_ports[which] == NULL || host_ports[which]->dead) {	/* a null port: the descriptor with no right */
		struct kport *to = m->reply.port;
		struct kmsg *r;
		uint8_t *rd;

		if (to == NULL || to->dead)
			return;
		r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
		r->data = rd = malloc(40, M_DARWIN_IPC, M_WAITOK | M_ZERO);
		r->size = 40;
		wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
		wr32(rd, 4, 40); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
		rd[28 + 10] = MM_MOVE_SEND;
		MQ_ENQ(&to->q, r);
		to->qn++; kq_post(to);
		mq_wake(to);
		return;
	}
	mig_reply(t, m, id, 0, host_ports[which], NULL, 0, NULL, 0);
}

/* a message of the kernel (sender pid 0, a zero audit token) to the resolver's port.  0, or ENXIO when nobody holds the port. */
int
darwin_mach_nspace_send(const void *data, uint32_t size)
{
	struct kport *to;
	struct kmsg *r;
	int error = ENXIO;

	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = malloc(size, M_DARWIN_IPC, M_WAITOK);
	memcpy(r->data, data, size);
	r->size = size;
	sx_xlock(&km_sx);
	to = host_ports[HOST_FILECOORDINATIOND];
	if (to != NULL && !to->dead) {
		MQ_ENQ(&to->q, r);
		to->qn++; kq_post(to);
		mq_wake(to);
		error = 0;
	}
	sx_xunlock(&km_sx);
	if (error != 0) {
		free(r->data, M_DARWIN_IPC);
		free(r, M_DARWIN_IPC);
	}
	return (error);
}

/* MACH_NOTIFY_DEAD_NAME (72): header, NDR, the name (mach_dead_name_notification_t) */
static void
notify_id(struct kport *to, int nid, uint32_t arg)
{
	struct kmsg *r;
	uint8_t *d;

	if (to->dead)
		return;
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = d = malloc(36, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->size = 36;
	wr32(d, 0, MM_MOVE_SEND_ONCE);
	wr32(d, 4, 36);
	wr32(d, 20, nid);
	wr32(d, 32, arg);
	MQ_ENQ(&to->q, r);
	to->qn++; kq_post(to);
	mq_wake(to);
}

static void
notify_dead_name(struct kport *to, uint32_t name)
{
	notify_id(to, 72, name);
}

/* the ports that have a no-more-senders request (each holds a reference); checked whenever a send right goes away */

/* debugging (kern.darwinator.debug >= 2): the process that holds the receive right of a port (or of the set it is in), 0 when none */
static pid_t
port_receiver_pid(struct kport *p, int *inset)
{
	int i, j;
	struct kport *want = p;

	*inset = 0;
	for (;;) {
		for (i = 0; i < KT_N; i++) {
			if (kt_tab[i] == NULL || !kt_tab[i]->used)
				continue;
			for (j = 0; j < KE_CNT(kt_tab[i]); j++)
				if (KENT(kt_tab[i], j)->used && KENT(kt_tab[i], j)->recv && KENT(kt_tab[i], j)->port == want)
					return (kt_tab[i]->pid);
		}
		if (want->set != NULL && want == p) { want = want->set; *inset = 1; continue; }
		return (0);
	}
}

/* a send right for the port is on its way in a queued message (XNU counts it: no notification while it is) */
static bool
ns_queued_in(struct kport *q, struct kport *p)
{
	struct kmsg *m;
	int i, j;

	TAILQ_FOREACH(m, &q->q, link) {
		for (i = 0; i < m->ncarry; i++)
			if (m->carry[i].port == p && disp_is_send(m->carry[i].disp))
				return (true);
		for (i = 0; i < m->nool; i++)
			if (m->ool[i].ports != NULL && disp_is_send(m->ool[i].disp))
				for (j = 0; j < (int)m->ool[i].count; j++)
					if (m->ool[i].ports[j] == p)
						return (true);
	}
	return (false);
}

/* the send rights that no name holds: in messages not yet received and in the special and registered slots of the tasks (only asked when no name is left) */
static bool
ns_elsewhere(struct kport *p)
{
	struct ktask *t;
	int i, j;

	if (p == boot_global)
		return (true);
	for (i = 0; i < KT_N; i++) {
		if ((t = kt_tab[i]) == NULL || !t->used)
			continue;
		for (j = 0; j < 8; j++)
			if (t->special[j] == p)
				return (true);
		for (j = 0; j < 3; j++)
			if (t->reg[j] == p)
				return (true);
		for (j = 0; j < KE_CNT(t); j++)
			if (KENT(t, j)->used && KENT(t, j)->recv && ns_queued_in(KENT(t, j)->port, p))
				return (true);
	}
	return (false);
}

static void
ns_check(void)
{
	struct kport *p;

	while ((p = STAILQ_FIRST(&ns_dirty)) != NULL) {
		STAILQ_REMOVE_HEAD(&ns_dirty, nslink);
		p->nsdirty = false;
		if (!p->dead && p->ns_port != NULL && p->srights == 0 && p->mscount >= p->ns_sync && !ns_elsewhere(p)) {	/* XNU: no senders and the make-send count has reached the sync of the request */
			struct kport *np = p->ns_port;

			p->ns_port = NULL;
			notify_id(np, 70, p->mscount);		/* MACH_NOTIFY_NO_SENDERS: the make-send count follows the NDR */
			kp_unref(np);
		}
		kp_unref(p);
	}
}

/* a reply with the return code and inline data after it (the layout of MIG for simple routines: header 24, NDR 8, RetCode 4, data) */
static void
mig_reply_data(struct kmsg *req, int id, int kr, const void *data, size_t datalen)
{
	struct kmsg *r;
	struct kport *rp;
	size_t size = 36 + (kr == 0 ? roundup2(datalen, 4) : 0);
	uint8_t *d;

	if (req->reply.port == NULL || req->reply.port->dead)
		return;
	rp = req->reply.port;
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = d = malloc(size, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->size = size;
	wr32(d, 0, MM_MOVE_SEND_ONCE);
	wr32(d, 4, size);
	wr32(d, 20, id + 100);
	wr32(d, 32, (uint32_t)kr);
	if (kr == 0 && datalen > 0)
		memcpy(d + 36, data, datalen);
	MQ_ENQ(&rp->q, r);
	rp->qn++; kq_post(rp);
	mq_wake(rp);
}

static uint32_t
entry_type(const struct kent *e)
{
	uint32_t type = 0;

	if (e->recv) type |= 1 << 17;				/* MACH_PORT_TYPE_RECEIVE */
	if (e->send > 0) type |= 1 << 16;			/* MACH_PORT_TYPE_SEND */
	if (e->sonce > 0) type |= 1 << 18;			/* MACH_PORT_TYPE_SEND_ONCE */
	if (e->port->dead && !e->recv) type |= 1 << 20;		/* MACH_PORT_TYPE_DEAD_NAME */
	if (e->port->kind == KP_SET) type = 1 << 19;		/* MACH_PORT_TYPE_PORT_SET */
	return (type);
}

/* a thread that has ended: its port is dead on a Mac, where the send fails (MACH_SEND_INVALID_DEST) */
static int
ds_gone(int kr)
{
	return (kr == KERN_TERMINATED ? 0x10000003 : kr);
}

/* mach_port_get_attributes (trap 40, MIG 3217): MACH_PORT_LIMITS_INFO (1), MACH_PORT_RECEIVE_STATUS (2: mach_port_status_t), MACH_PORT_DNREQUESTS_SIZE (3); the number of ints, 0: no such flavor */
static int
port_attributes(const struct kport *p, uint32_t flavor, uint32_t *out)
{
	uint32_t qlimit = p->qlimit != 0 ? p->qlimit : 5;

	if (flavor == 1) { out[0] = qlimit; return (1); }
	if (flavor == 2) {
		out[0] = p->set != NULL ? 1 : 0;		/* pset; seqno is 0 */
		out[2] = p->mscount;
		out[3] = qlimit;
		out[4] = (uint32_t)p->qn;			/* msgcount; sorights is 0 */
		out[6] = p->srights > 0;
		return (10);
	}
	if (flavor == 3) { out[0] = 0; return (1); }
	return (0);
}

/* the routines that only answer questions: the answers are what this system can say */
static bool
mig_info(struct thread *td, struct ktask *t, struct kport *dest, struct kmsg *m, int id)
{
	uint8_t *d = m->data;
	struct proc *p = dest->kind == KP_TASK && dest->kp != NULL ? dest->kp : td->td_proc;
	uint32_t a, b, out[64];
	int n;

	memset(out, 0, sizeof(out));
	if (darwin_debug >= 2)
		printf("darwinator: %s[%d]: MIG request %d to a port of kind %d\n", td->td_proc->p_comm, td->td_proc->p_pid, id, dest->kind);
	switch (id) {
	case 3201:					/* mach_port_type(task, name, *ptype) */
		{
			struct kent *e = m->size >= 36 ? ent_by_name(t, rd32(d, 32)) : NULL;
			uint32_t type;

			if (e == NULL) { mig_reply_data(m, id, KERN_INVALID_NAME, NULL, 0); return (true); }
			type = entry_type(e);
			mig_reply_data(m, id, 0, &type, 4);
			return (true);
		}
	case 3215:					/* mach_port_extract_right(task, name, msgt_name, *poly, *poly_type): a right to the port of the name, in the reply (a send-once or a send right made from the receive right) */
		{
			struct kent *e = m->size >= 40 ? ent_by_name(t, rd32(d, 32)) : NULL;
			uint32_t mt = m->size >= 40 ? rd32(d, 36) : 0;
			struct kmsg *r;
			uint8_t *rd;
			int disp = mt == MM_MAKE_SEND_ONCE || mt == MM_MOVE_SEND_ONCE ? MM_MAKE_SEND_ONCE : MM_MAKE_SEND;

			if (e == NULL || !e->recv) { mig_reply_data(m, id, e == NULL ? KERN_INVALID_NAME : KERN_INVALID_RIGHT, NULL, 0); return (true); }
			if (m->reply.port == NULL || m->reply.port->dead)
				return (true);
			r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->data = rd = malloc(40, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->size = 40;							/* only the port descriptor: the type of the right is its disposition (no NDR, no other field) */
			wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
			wr32(rd, 4, 40); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
			r->carry[0].port = e->port; e->port->refs++; r->carry[0].disp = disp; r->carry[0].nameoff = 28;
			r->ncarry = 1;
			rd[28 + 10] = disp == MM_MAKE_SEND_ONCE ? 18 : 17; rd[28 + 11] = 0;
			TAILQ_INSERT_TAIL(&m->reply.port->q, r, link);
			m->reply.port->qn++; kq_post(m->reply.port);
			mq_wake(m->reply.port);
			return (true);
		}
	case 3217:					/* mach_port_get_attributes(task, name, flavor, *info, *count) */
		{
			struct kent *e = m->size >= 44 ? ent_by_name(t, rd32(d, 32)) : NULL;

			a = m->size >= 44 ? rd32(d, 36) : 0;
			if (e == NULL) { mig_reply_data(m, id, KERN_INVALID_NAME, NULL, 0); return (true); }
			n = port_attributes(e->port, a, out);
			if (n == 0) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			{
				uint32_t buf[2 + 16];

				buf[0] = (uint32_t)n;
				memcpy(buf + 1, out, n * 4);
				mig_reply_data(m, id, 0, buf, (n + 1) * 4);			/* infoCnt, then the info */
			}
			return (true);
		}
	case 3612:					/* thread_info(thread, flavor, *info, *count) */
		{
			uint32_t buf[1 + 32];

			if (dest->kind != KP_THREAD) return (false);
			a = m->size >= 40 ? rd32(d, 32) : 0;
			b = m->size >= 40 ? rd32(d, 36) : 0;
			memset(buf, 0, sizeof(buf));
			n = darwin_thread_info(kport_thread_pid(dest, td), kport_thread_tid(dest, td), a, MIN(b, 32), buf + 1, &buf[0],
			    darwin_task_suspend_count(dest->kp != NULL ? dest->kp : td->td_proc));
			mig_reply_data(m, id, ds_gone(n), buf, n == 0 ? (buf[0] + 1) * 4 : 0);
			return (true);
		}
	case 3601:					/* act_get_state(thread, ...): not of the calling thread */
	case 3603:					/* thread_get_state(thread, flavor, *state, *count) */
		{
			uint32_t flavor, cnt, *buf;
			lwpid_t tid;
			int kr;

			if (dest->kind != KP_THREAD) return (false);
			flavor = m->size >= 40 ? rd32(d, 32) : 0;
			cnt = m->size >= 40 ? MIN(rd32(d, 36), DARWIN_STATE_MAX) : 0;
			tid = kport_thread_tid(dest, td);
			buf = malloc((1 + DARWIN_STATE_MAX) * 4, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			kr = id == 3601 && tid == td->td_tid ? KERN_INVALID_ARGUMENT :
			    darwin_thread_get_state(td, kport_thread_pid(dest, td), tid, flavor, buf + 1, &cnt);
			buf[0] = kr == 0 ? cnt : 0;
			mig_reply_data(m, id, ds_gone(kr), buf, kr == 0 ? (cnt + 1) * 4 : 0);
			free(buf, M_DARWIN_IPC);
			return (true);
		}
	case 3602:					/* act_set_state(thread, flavor, state[]): not of the calling thread */
	case 3604:					/* thread_set_state(thread, flavor, state[]) */
		{
			uint32_t flavor, cnt, *buf;
			lwpid_t tid;
			int kr;

			if (dest->kind != KP_THREAD) return (false);
			flavor = m->size >= 40 ? rd32(d, 32) : 0;
			cnt = m->size >= 40 ? rd32(d, 36) : 0;
			tid = kport_thread_tid(dest, td);
			if (cnt > DARWIN_STATE_MAX || m->size < 40 + (size_t)cnt * 4 || (id == 3602 && tid == td->td_tid))
				kr = KERN_INVALID_ARGUMENT;
			else {
				buf = malloc(DARWIN_STATE_MAX * 4, M_DARWIN_IPC, M_WAITOK | M_ZERO);
				memcpy(buf, d + 40, cnt * 4);
				kr = darwin_thread_set_state(td, kport_thread_pid(dest, td), tid, flavor, buf, cnt);
				free(buf, M_DARWIN_IPC);
			}
			mig_reply_data(m, id, ds_gone(kr), NULL, 0);
			return (true);
		}
	case 3605:					/* thread_suspend (of the calling thread too: HIServices' SOME_OTHER_THREAD_SWALLOWED_AT_LEAST_ONE_EXCEPTION parks itself) */
		if (dest->kind != KP_THREAD) return (false);
		mig_reply_data(m, id, ds_gone(darwin_thread_suspend(td, kport_thread_pid(dest, td), kport_thread_tid(dest, td))), NULL, 0);
		return (true);
	case 3606:					/* thread_resume */
		if (dest->kind != KP_THREAD) return (false);
		mig_reply_data(m, id, ds_gone(darwin_thread_resume(td, kport_thread_pid(dest, td), kport_thread_tid(dest, td))), NULL, 0);
		return (true);
	case 3607: case 3608:				/* thread_abort, thread_abort_safely */
		if (dest->kind != KP_THREAD) return (false);
		mig_reply_data(m, id, ds_gone(darwin_thread_abort(kport_thread_pid(dest, td), kport_thread_tid(dest, td))), NULL, 0);
		return (true);
	case 3600:					/* thread_terminate: every thread here is a pthread; macOS 26.7.2 answers MACH_SEND_INVALID_DEST for one and the thread lives */
		if (dest->kind != KP_THREAD) return (false);
		mig_reply_data(m, id, 0x10000003 /* MACH_SEND_INVALID_DEST */, NULL, 0);
		return (true);
	case 3613:					/* thread_set_exception_ports(thread, mask, new_port, behavior, flavor): stored per thread */
	case 3614:					/* thread_get_exception_ports(thread, mask) */
	case 3615:					/* thread_swap_exception_ports: get, then set */
		{
			static const struct kexc none[KEXC_N];
			struct ktask *tt;
			struct kexc old[KEXC_N], *e;
			lwpid_t tid;
			uint32_t mask;
			int kr = KERN_SUCCESS, i;

			if (dest->kind != KP_THREAD) return (false);
			tid = kport_thread_tid(dest, td);
			if ((tt = dest->kp != NULL ? kt_get(dest->kp, true) : t) == NULL) { mig_reply_data(m, id, KERN_FAILURE, NULL, 0); return (true); }
			if (id == 3613) {
				mig_reply(t, m, id, kexc_set(tt, m, d, tid, false), NULL, NULL, 0, NULL, 0);
				return (true);
			}
			/* the mask: get has it after the NDR record, swap after the port descriptor too */
			mask = id == 3614 ? (m->size >= 36 ? rd32(d, 32) : ~0U) : (m->size >= 60 ? rd32(d, 48) : ~0U);
			if ((mask & ~0x3ffeU) != 0) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			e = kexc_thread(tt, tid);
			if (id == 3614) {
				kexc_reply(m, id, e, mask);
				return (true);
			}
			memcpy(old, e != NULL ? e : none, sizeof(old));
			for (i = 1; i < KEXC_N; i++)		/* the answer's references, before the set drops the task's */
				if (old[i].port != NULL)
					old[i].port->refs++;
			if ((kr = kexc_set(tt, m, d, tid, false)) != KERN_SUCCESS)
				mig_reply_data(m, id, kr, NULL, 0);
			else
				kexc_reply(m, id, old, mask);
			for (i = 1; i < KEXC_N; i++)
				kp_unref(old[i].port);
			return (true);
		}
	case 3632:					/* thread_suspend2(thread, *token): a hold that lasts while the token has send rights */
		{
			struct kport *tok;
			struct proc *tp;
			lwpid_t tid;
			int kr;

			if (dest->kind != KP_THREAD) return (false);
			tid = kport_thread_tid(dest, td);
			tp = dest->kp != NULL ? dest->kp : td->td_proc;
			if (m->reply.port == NULL || m->reply.port->dead)
				return (true);
			kr = darwin_thread_suspend(td, tp->p_pid, tid);
			if (kr != 0) { mig_reply_data(m, id, ds_gone(kr), NULL, 0); return (true); }
			for (tok = resume_tokens; tok != NULL; tok = tok->rnext)
				if (tok->kp == tp && tok->kpid == (pid_t)tid && !tok->dead)
					break;
			if (tok == NULL) {
				tok = kp_new(KP_RESUME); tok->kp = tp; tok->kpid = (pid_t)tid;
				tok->rnext = resume_tokens; resume_tokens = tok;
			} else
				tok->refs++;
			tok->thrholds++;
			mig_reply(t, m, id, 0, tok, NULL, 0, NULL, 0);
			kp_unref(tok);			/* the message and then the names hold it */
			return (true);
		}
	case 3633:					/* thread_resume2(token): the request port is the token, one send right of it is used up by this call */
		{
			int kr = KERN_INVALID_ARGUMENT;

			if (dest->kind == KP_RESUME && dest->thrholds > 0) {
				dest->thrholds--;
				kr = ds_gone(darwin_thread_resume(td, dest->kp->p_pid, (lwpid_t)dest->kpid));
			} else if (dest->kind == KP_RESUME)
				kr = KERN_FAILURE;
			mig_reply_data(m, id, kr, NULL, 0);
			return (true);
		}
	case 3609: case 3611:				/* thread_depress_abort (no depression here), set_special_port: accepted */
		if (dest->kind != KP_THREAD) return (false);
		mig_reply_data(m, id, 0, NULL, 0);
		return (true);
	case 3617:				/* thread_policy_set(thread, flavor, info[], count): THREAD_TIME_CONSTRAINT_POLICY (2) puts the thread in the real-time class (an audio IO thread must not wait for timeshare threads);
						 * the standard / timeshare policy (1) takes it out.  No budget is enforced (XNU demotes a thread that overruns its computation); kern.darwinator.realtime=0 turns this off */
		{
			uint32_t flavor = m->size >= 40 ? rd32(d, 32) : 0;
			lwpid_t tid = dest->kpid != 0 ? (lwpid_t)dest->kpid : td->td_tid;

			if (dest->kind != KP_THREAD) return (false);
			if (darwin_realtime && (flavor == 2 || flavor == 1) && (dest->kp == NULL || dest->kp == td->td_proc)) {
				struct thread *other = tdfind(tid, td->td_proc->p_pid);

				if (other != NULL) {
					struct rtprio rtp = { RTP_PRIO_REALTIME, RTP_PRIO_MAX / 2 };

					if (flavor == 1) { rtp.type = RTP_PRIO_NORMAL; rtp.prio = 0; }
					if (flavor == 2 || PRI_BASE(other->td_pri_class) == PRI_REALTIME)
						(void)rtp_to_pri(&rtp, other);
					PROC_UNLOCK(other->td_proc);
				}
			}
			mig_reply_data(m, id, 0, NULL, 0);
			return (true);
		}
	case 3618:				/* thread_policy_get(thread, flavor, *info, *infoCnt, *get_default): THREAD_EXTENDED_POLICY, a timeshare thread.  CoreAudio asks whether its thread is a real-time one and logs, without end, when the call fails */
		{
			uint32_t out[3] = { 1, 1, 0 };	/* one number: timeshare; not the default values */

			if (dest->kind != KP_THREAD) return (false);
			mig_reply_data(m, id, 0, out, sizeof(out));
			return (true);
		}
	case 4815:					/* mach_vm_region_recurse(task, *address, *size, *depth, *info, *infoCnt): vm_region_submap_info_64 (19 words); there are no submaps here (CoreSymbolication walks a task with it) */
		{
			uint32_t buf[6 + 19], *info = buf + 6, cnt;
			uint64_t addr, rstart = 0, rsize = 0;
			vm_map_t map;
			vm_map_entry_t ent;
			bool found = false;

			if (m->size < 48 || p->p_vmspace == NULL) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			addr = rd64(d, 32);
			cnt = MIN(rd32(d, 44), 19);
			memset(buf, 0, sizeof(buf));
			map = &p->p_vmspace->vm_map;
			vm_map_lock_read(map);
			VM_MAP_ENTRY_FOREACH(ent, map) {
				if (ent->end <= addr || (ent->eflags & MAP_ENTRY_IS_SUB_MAP) != 0)
					continue;
				rstart = ent->start; rsize = ent->end - ent->start;
				info[0] = ent->protection & 7; info[1] = ent->max_protection & 7; info[2] = ent->inheritance == VM_INHERIT_SHARE ? 0 : 1;
				memcpy(&info[3], &ent->offset, 8);
				info[10] = 1;								/* ref_count */
				((uint8_t *)&info[11])[3] = (ent->eflags & MAP_ENTRY_COW) != 0 ? 1 /* SM_COW */ : ent->inheritance == VM_INHERIT_SHARE ? 4 /* SM_SHARED */ : 2 /* SM_PRIVATE */;
				found = true;
				break;
			}
			vm_map_unlock_read(map);
			if (!found) { mig_reply_data(m, id, 1 /* KERN_INVALID_ADDRESS */, NULL, 0); return (true); }
			memcpy(buf, &rstart, 8); memcpy(buf + 2, &rsize, 8);
			buf[4] = 0;									/* nesting depth */
			buf[5] = cnt;
			mig_reply_data(m, id, 0, buf, (6 + cnt) * 4);
			return (true);
		}
	case 4816:					/* mach_vm_region(task,*address, *size, flavor, *info, *infoCnt, *object_name): VM_REGION_BASIC_INFO_64 (9) */
		{
			uint64_t addr, rstart = 0, rsize = 0;
			uint32_t flavor, buf9[9];
			vm_map_t map;
			vm_map_entry_t ent;
			bool found = false;
			struct kmsg *r;
			uint8_t *rd;

			if (m->size < 48 || m->reply.port == NULL || m->reply.port->dead) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			addr = rd64(d, 32); flavor = rd32(d, 40);
			if (flavor != 9 || p->p_vmspace == NULL) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			memset(buf9, 0, sizeof(buf9));
			map = &p->p_vmspace->vm_map;
			vm_map_lock_read(map);
			VM_MAP_ENTRY_FOREACH(ent, map) {
				if (ent->end <= addr || (ent->eflags & MAP_ENTRY_IS_SUB_MAP) != 0)
					continue;
				rstart = ent->start; rsize = ent->end - ent->start;
				buf9[0] = ent->protection & 7; buf9[1] = ent->max_protection & 7; buf9[2] = ent->inheritance == VM_INHERIT_SHARE ? 0 : 1;
				buf9[3] = (ent->eflags & MAP_ENTRY_COW) == 0 ? 1 : 0;			/* shared */
				memcpy(&buf9[5], &ent->offset, 8);
				found = true;
				break;
			}
			vm_map_unlock_read(map);
			if (!found) { mig_reply_data(m, id, 1 /* KERN_INVALID_ADDRESS */, NULL, 0); return (true); }
			r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->data = rd = malloc(104, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->size = 104;
			wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
			wr32(rd, 4, 104); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
			rd[28 + 10] = MM_MOVE_SEND; rd[28 + 11] = 0;			/* object_name: the null port */
			memcpy(rd + 48, &rstart, 8); memcpy(rd + 56, &rsize, 8);
			wr32(rd, 64, 9);
			memcpy(rd + 68, buf9, sizeof(buf9));
			TAILQ_INSERT_TAIL(&m->reply.port->q, r, link);
			m->reply.port->qn++; kq_post(m->reply.port);
			mq_wake(m->reply.port);
			return (true);
		}
	case 4808:					/* mach_vm_read_overwrite(task, address, size, data, *outsize): into the memory of the caller */
	case 4804:					/* mach_vm_read(task, address, size, *data[], *dataCnt): out of line memory in the reply */
		{
			uint64_t addr, size, dst = 0;
			uint8_t *kb;
			int error;

			if (m->size < 48) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			addr = rd64(d, 32); size = rd64(d, 40);
			if (id == 4808) { if (m->size < 56) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); } dst = rd64(d, 48); }
			if (size == 0 || size > (1 << 20)) { mig_reply_data(m, id, size == 0 ? 0 : KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			kb = malloc(size, M_DARWIN_IPC, M_WAITOK);
			sx_xunlock(&km_sx);					/* the memory of a process is read with the lock dropped (it can fault and sleep) */
			error = p == td->td_proc ? copyin((void *)(uintptr_t)addr, kb, size) : proc_readmem(td, p, (vm_offset_t)addr, kb, size) == (ssize_t)size ? 0 : EFAULT;
			if (error == 0 && id == 4808)
				error = copyout(kb, (void *)(uintptr_t)dst, size);
			sx_xlock(&km_sx);
			if (error != 0) { free(kb, M_DARWIN_IPC); mig_reply_data(m, id, 1 /* KERN_INVALID_ADDRESS */, NULL, 0); return (true); }
			if (id == 4808) {
				uint64_t os = size;

				free(kb, M_DARWIN_IPC);
				mig_reply_data(m, id, 0, &os, 8);
			} else if (m->reply.port != NULL && !m->reply.port->dead) {
				struct kmsg *r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
				uint8_t *rd = r->data = malloc(56, M_DARWIN_IPC, M_WAITOK | M_ZERO);

				r->size = 56;
				wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
				wr32(rd, 4, 56); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
				r->ool[0].type = 1; r->ool[0].off = 28; r->ool[0].size = (uint32_t)size; r->ool[0].data = kb;
				r->nool = 1;
				wr32(rd, 28 + 12, (uint32_t)size); rd[28 + 11] = 1;
				wr32(rd, 52, (uint32_t)size);
				TAILQ_INSERT_TAIL(&m->reply.port->q, r, link);
				m->reply.port->qn++; kq_post(m->reply.port);
				mq_wake(m->reply.port);
			} else
				free(kb, M_DARWIN_IPC);
			return (true);
		}
	case 4806:					/* mach_vm_write(task, address, data (out of line), dataCnt) */
		{
			uint64_t addr;
			int error;

			if (m->size < 64 || m->nool != 1 || m->ool[0].type != 1) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			addr = rd64(d, 52);			/* hdr 24, ndesc 4, descriptor 16, NDR 8, then the address */
			sx_xunlock(&km_sx);
			error = p == td->td_proc ? copyout(m->ool[0].data, (void *)(uintptr_t)addr, m->ool[0].size) : proc_writemem(td, p, (vm_offset_t)addr, m->ool[0].data, m->ool[0].size) == (ssize_t)m->ool[0].size ? 0 : EFAULT;
			sx_xlock(&km_sx);
			mig_reply_data(m, id, error == 0 ? 0 : 1, NULL, 0);
			return (true);
		}
	case 4807:					/* mach_vm_copy(task, source, size, dest) */
	case 3808:					/* vm_copy: the same */
		{
			uint64_t src, size, dst, off = 0;
			uint8_t *kb;
			int error = 0;

			if (m->size < 56) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			src = rd64(d, 32); size = rd64(d, 40); dst = rd64(d, 48);
			kb = malloc(1 << 16, M_DARWIN_IPC, M_WAITOK);
			sx_xunlock(&km_sx);
			while (off < size && error == 0) {
				size_t n = MIN((uint64_t)(1 << 16), size - off);

				error = p == td->td_proc ? copyin((void *)(uintptr_t)(src + off), kb, n) : proc_readmem(td, p, (vm_offset_t)(src + off), kb, n) == (ssize_t)n ? 0 : EFAULT;
				if (error == 0)
					error = p == td->td_proc ? copyout(kb, (void *)(uintptr_t)(dst + off), n) : proc_writemem(td, p, (vm_offset_t)(dst + off), kb, n) == (ssize_t)n ? 0 : EFAULT;
				off += n;
			}
			sx_xlock(&km_sx);
			free(kb, M_DARWIN_IPC);
			mig_reply_data(m, id, error == 0 ? 0 : 1 /* KERN_INVALID_ADDRESS */, NULL, 0);
			return (true);
		}
	case 1000:					/* clock_get_time(clock, *cur_time): a mach_timespec_t (two 32 bit numbers); the clock port has the calendar clock (kpid 1) or the system clock (0) */
		{
			struct timespec ts;
			uint32_t tv[2];

			if (dest->kind != KP_CLOCK) return (false);
			if (dest->kpid == 1) nanotime(&ts); else nanouptime(&ts);
			tv[0] = (uint32_t)ts.tv_sec; tv[1] = (uint32_t)ts.tv_nsec;
			mig_reply_data(m, id, 0, tv, 8);
			return (true);
		}
	case 1001:					/* clock_get_attributes(clock, flavor, *attr, *count): CLOCK_GET_TIME_RES (1): 10 ms, what macOS says (a count of 1) */
		{
			uint32_t buf[2] = { 1, 10000000 };

			if (dest->kind != KP_CLOCK) return (false);
			mig_reply_data(m, id, 0, buf, sizeof(buf));
			return (true);
		}
	case 3204:					/* mach_port_allocate(task, right, *name) */
		{
			uint32_t right = m->size >= 36 ? rd32(d, 32) : 99;
			struct kport *np;
			struct kent *ne;

			if (right != MACH_PORT_RIGHT_RECEIVE && right != MACH_PORT_RIGHT_PORT_SET) { mig_reply_data(m, id, KERN_INVALID_VALUE, NULL, 0); return (true); }
			np = kp_new(right == MACH_PORT_RIGHT_PORT_SET ? KP_SET : KP_PORT);
			ne = ent_add(t, np, MM_MOVE_RECEIVE);
			np->refs--;
			if (ne == NULL) { kp_unref(np); mig_reply_data(m, id, KERN_NO_SPACE, NULL, 0); return (true); }
			a = ne->name;
			mig_reply_data(m, id, 0, &a, 4);
			return (true);
		}
	case 3240:					/* mach_port_is_connection_for_service(task, connection_port, service_port, *filter_policy_id): libxpc asks it for every connection that comes to a service; here every connection is for the service, with no filter */
		{
			uint64_t fid = 0;

			mig_reply_data(m, id, 0, &fid, 8);
			return (true);
		}
	case 3205: case 3232:				/* mach_port_destroy(task, name), mach_port_destruct(task, name, srdelta, guard): every right of the name goes */
	case 3206:					/* mach_port_deallocate(task, name): one send or send-once right, or the dead name */
	case 3208:					/* mach_port_mod_refs(task, name, right, delta) */
	case 3207:					/* mach_port_get_refs(task, name, right, *refs) */
		{
			struct kent *e = m->size >= 36 ? ent_by_name(t, rd32(d, 32)) : NULL;
			int right = m->size >= 40 ? (int)rd32(d, 36) : 0, delta = m->size >= 44 ? (int)rd32(d, 40) : 0, kr = KERN_SUCCESS;

			if (e == NULL) {
				bool nobody = m->size >= 36 && name_is_nobody(rd32(d, 32)) && (id == 3206 ||
				    (id == 3208 && (right == MACH_PORT_RIGHT_SEND || right == MACH_PORT_RIGHT_SEND_ONCE)));
				mig_reply_data(m, id, nobody ? KERN_SUCCESS : KERN_INVALID_NAME, NULL, 0); return (true);
			}
			if (id == 3205 || id == 3232) {
				if (e->recv) { e->recv = false; receive_gone(e->port); }
				if (e->sonce > 0) sonce_destroyed(e->port, e->sonce);
				e_send(e, -e->send); e->sonce = 0;
			} else if (id == 3206) {
				if (e->send > 0) e_send(e, -1);
				else if (e->sonce > 0) { e->sonce--; sonce_destroyed(e->port, 1); }
				else if (e->recv) kr = KERN_INVALID_RIGHT;
			} else if (id == 3208) {
				kr = KERN_INVALID_RIGHT;
				if (((right == MACH_PORT_RIGHT_RECEIVE && delta < 0) || (right == MACH_PORT_RIGHT_PORT_SET && delta == -1 && e->port->kind == KP_SET)) && e->recv) { e->recv = false; receive_gone(e->port); kr = KERN_SUCCESS; }
				else if (right == MACH_PORT_RIGHT_SEND && e->send > 0 && e->send + delta >= 0) { e_send(e, delta); kr = KERN_SUCCESS; }
				else if (right == MACH_PORT_RIGHT_SEND_ONCE && e->sonce > 0 && e->sonce + delta >= 0) { e->sonce += delta; kr = KERN_SUCCESS; if (delta < 0) sonce_destroyed(e->port, -delta); }
			} else {
				a = right == MACH_PORT_RIGHT_SEND ? e->send : right == MACH_PORT_RIGHT_RECEIVE ? (e->recv ? 1 : 0) : right == MACH_PORT_RIGHT_SEND_ONCE ? e->sonce : 0;
				if (right == 4) a = (e->port->dead && !e->recv) ? 1 : 0;	/* MACH_PORT_RIGHT_DEAD_NAME */
				if (darwin_debug >= 1) {		/* a program that asks for the rights of its ports in a loop: where from (the frames of the user stack, once in 200000 calls) */
					static u_long calls;

					if ((++calls % 200000) == 1) {
						uint64_t fp = TF_FP(td->td_frame), ret[6];
						int q;

						for (q = 0; q < 6; q++) {
							ret[q] = 0;
							if (fp == 0 || copyin((void *)(fp + 8), &ret[q], 8) != 0 || copyin((void *)fp, &fp, 8) != 0)
								break;
						}
						printf("darwinator: %s[%d]: mach_port_get_refs loop (call %lu), frames %#lx %#lx %#lx %#lx %#lx %#lx\n", td->td_proc->p_comm, td->td_proc->p_pid, calls, (u_long)ret[0], (u_long)ret[1], (u_long)ret[2], (u_long)ret[3], (u_long)ret[4], (u_long)ret[5]);
					}
				}
				mig_reply_data(m, id, 0, &a, 4);
				return (true);
			}
			ent_drop_if_empty(e);
			ns_check();
			mig_reply_data(m, id, kr, NULL, 0);
			return (true);
		}
	case 3222:					/* mach_port_get_srights(task, name, *srights) */
		{
			struct kent *e = m->size >= 36 ? ent_by_name(t, rd32(d, 32)) : NULL;

			if (e == NULL || !e->recv) { mig_reply_data(m, id, e == NULL ? KERN_INVALID_NAME : KERN_INVALID_RIGHT, NULL, 0); return (true); }
			a = (uint32_t)e->port->srights;
			mig_reply_data(m, id, 0, &a, 4);
			return (true);
		}
	case 3210:					/* mach_port_set_mscount(task, name, mscount) */
		{
			struct kent *e = m->size >= 40 ? ent_by_name(t, rd32(d, 32)) : NULL;

			if (e != NULL && e->recv) e->port->mscount = rd32(d, 36);
			mig_reply_data(m, id, e == NULL ? KERN_INVALID_NAME : (e->recv ? 0 : KERN_INVALID_RIGHT), NULL, 0);
			return (true);
		}
	case 3413:					/* task_set_exception_ports */
	case 3414:					/* task_get_exception_ports */
	case 3415:					/* task_swap_exception_ports */
		{
			struct ktask *tt;
			struct kexc old[KEXC_N];
			uint32_t mask;
			int kr, i;

			if (dest->kind != KP_TASK) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			if ((tt = dest->kp != NULL ? kt_get(dest->kp, true) : t) == NULL) { mig_reply_data(m, id, KERN_FAILURE, NULL, 0); return (true); }
			if (id == 3413) {
				mig_reply(t, m, id, kexc_set(tt, m, d, 0, true), NULL, NULL, 0, NULL, 0);
				return (true);
			}
			mask = id == 3414 ? (m->size >= 36 ? rd32(d, 32) : ~0U) : (m->size >= 60 ? rd32(d, 48) : ~0U);
			if ((mask & ~0x3ffeU) != 0) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			if (id == 3414) {
				kexc_reply(m, id, tt->texc, mask);
				return (true);
			}
			memcpy(old, tt->texc, sizeof(old));
			for (i = 1; i < KEXC_N; i++)
				if (old[i].port != NULL)
					old[i].port->refs++;
			if ((kr = kexc_set(tt, m, d, 0, true)) != KERN_SUCCESS)
				mig_reply_data(m, id, kr, NULL, 0);
			else
				kexc_reply(m, id, old, mask);
			for (i = 1; i < KEXC_N; i++)
				kp_unref(old[i].port);
			return (true);
		}
	case 3218:					/* mach_port_set_attributes(task, name, flavor, *info, count): the queue limit is kept; the rest is accepted */
		{
			struct kent *e = m->size >= 48 ? ent_by_name(t, rd32(d, 32)) : NULL;

			if (e != NULL && rd32(d, 36) == 1) {
				if (rd32(d, 44) > 1024) { mig_reply_data(m, id, KERN_INVALID_VALUE, NULL, 0); return (true); }
				e->port->qlimit = rd32(d, 44);
			}
			mig_reply_data(m, id, 0, NULL, 0);
			return (true);
		}
	case 3230:					/* mach_port_kobject(task, name, *object_type, *object_address): the IKOT type; the address is 0 as on a release kernel */
		{
			struct kent *e = m->size >= 36 ? ent_by_name(t, rd32(d, 32)) : NULL;
			uint32_t buf[3] = { 0, 0, 0 };

			if (e == NULL) { mig_reply_data(m, id, KERN_INVALID_NAME, NULL, 0); return (true); }
			buf[0] = e->port->kind == KP_THREAD ? 1 : e->port->kind == KP_TASK ? 2 : e->port->kind == KP_HOST ? 3 : 0;
			mig_reply_data(m, id, 0, buf, sizeof(buf));
			return (true);
		}
	case 3421:					/* task_policy_get(task, flavor, *info, *count, *get_default): TASK_CATEGORY_POLICY (1): no role is kept */
		{
			uint32_t buf[1 + 16 + 1] = { 0 };

			b = m->size >= 44 ? MIN(rd32(d, 36), 16) : 0;
			if (m->size >= 36 && rd32(d, 32) == 1)
				b = 1;
			buf[0] = b;
			mig_reply_data(m, id, 0, buf, (b + 2) * 4);		/* count, the info, get_default (FALSE) */
			return (true);
		}
	case 3442:					/* task_generate_corpse: there are no corpses; macOS answers a program about itself the same */
		mig_reply_data(m, id, 6 /* KERN_RESOURCE_SHORTAGE */, NULL, 0);
		return (true);
	case 4803:					/* mach_vm_inherit(task, address, size, inheritance) */
	case 4809:					/* mach_vm_msync(task, address, size, sync_flags) */
	case 4810:					/* mach_vm_behavior_set(task, address, size, behavior) */
	case 4814:					/* mach_vm_page_query(task, offset, *disposition, *ref_count) */
		{
			/* Mach's numbers of inheritance, of VM_SYNC_* and of kern_return_t are FreeBSD's */
			static const int behav[7] = { MADV_NORMAL, MADV_RANDOM, MADV_SEQUENTIAL, MADV_NORMAL, MADV_WILLNEED, MADV_DONTNEED, MADV_FREE };
			struct vmspace *vs;
			vm_map_t map;
			vm_offset_t start, end;
			uint64_t addr, size = 0;
			uint32_t arg = 0, res[2] = { 0, 0 };
			int kr = 0;

			if (m->size < (id == 4814 ? 40 : 52) || (dest->kind != KP_TASK)) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			addr = rd64(d, 32);
			if (id != 4814) { size = rd64(d, 40); arg = rd32(d, 48); }
			sx_xunlock(&km_sx);
			vs = vmspace_acquire_ref(p);
			if (vs == NULL)
				kr = KERN_INVALID_ARGUMENT;
			else {
				map = &vs->vm_map;
				start = trunc_page(addr);
				end = round_page(addr + MAX(size, 1));
				if (end <= start || start < vm_map_min(map) || end > vm_map_max(map))
					kr = KERN_INVALID_ADDRESS;
				else if (id == 4803)
					kr = arg > 2 ? KERN_INVALID_ARGUMENT : vm_map_inherit(map, start, end, arg);
				else if (id == 4809)
					kr = vm_map_sync(map, start, end, (arg & 2) != 0, (arg & 4) != 0);
				else if (id == 4810)
					kr = arg < nitems(behav) ? vm_map_madvise(map, start, end, behav[arg]) : 0;
				else {
					vm_paddr_t pa = 0;
					int inc = pmap_mincore(vmspace_pmap(vs), start, &pa);

					if (inc & MINCORE_INCORE) {
						res[0] = 1 /* VM_PAGE_QUERY_PAGE_PRESENT */ | ((inc & MINCORE_MODIFIED) != 0 ? 8 /* DIRTY */ : 0);
						res[1] = 1;
					}
				}
				vmspace_free(vs);
			}
			sx_xlock(&km_sx);
			mig_reply_data(m, id, kr, id == 4814 && kr == 0 ? res : NULL, id == 4814 && kr == 0 ? sizeof(res) : 0);
			return (true);
		}
	case 3216:					/* mach_port_set_seqno: accepted */
	case 8000: case 8001:				/* task_restartable_ranges_register (the ranges are not used), task_restartable_ranges_synchronize: libobjc needs them to answer 0 */
	case 3406:					/* task_set_info */
	case 3420: case 3423:				/* task_policy_set, task_policy */
	case 3444: case 3445:				/* task_register_dyld_image_infos / unregister */
	case 3447: case 3448:				/* dyld shared cache image info / state */
		mig_reply_data(m, id, 0, NULL, 0);
		return (true);
	case 3407: case 3408:				/* task_suspend, task_resume */
		{
			pid_t pid;

			if (dest->kind != KP_TASK) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			pid = dest->kp != NULL ? dest->kpid : td->td_proc->p_pid;
			mig_reply_data(m, id, id == 3407 ? darwin_task_suspend(td, pid, 1) : darwin_task_resume(td, pid, 1), NULL, 0);
			return (true);
		}
	case 3437:					/* task_resume2(token): the request port is the token of task_suspend2, used up by this call */
		{
			if (dest->kind != KP_TASK || !dest->susp) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			dest->susp = false;
			mig_reply_data(m, id, darwin_task_resume(td, dest->kpid, 0), NULL, 0);
			return (true);
		}
	case 3229:					/* mach_port_set_context(task, name, context u64): the context of a receive right */
		{
			struct kent *e = m->size >= 44 ? ent_by_name(t, rd32(d, 32)) : NULL;

			if (e == NULL || !e->recv) { mig_reply_data(m, id, e == NULL ? KERN_INVALID_NAME : KERN_INVALID_RIGHT, NULL, 0); return (true); }
			e->port->context = (uint64_t)rd32(d, 36) | ((uint64_t)rd32(d, 40) << 32);
			if (darwin_debug >= 1)
				printf("darwinator: %s[%d]: mach_port_set_context(name %#x, %#lx)\n", td->td_proc->p_comm, td->td_proc->p_pid, rd32(d, 32), (u_long)e->port->context);
			mig_reply_data(m, id, 0, NULL, 0);
			return (true);
		}
	case 3228:					/* mach_port_get_context(task, name, *context: 8 bytes) */
		{
			struct kent *e = m->size >= 36 ? ent_by_name(t, rd32(d, 32)) : NULL;
			uint64_t cv = e != NULL && e->recv ? e->port->context : 0;

			if (e == NULL || !e->recv) { mig_reply_data(m, id, e == NULL ? KERN_INVALID_NAME : KERN_INVALID_RIGHT, NULL, 0); return (true); }
			mig_reply_data(m, id, 0, &cv, 8);
			return (true);
		}
	case 3405:					/* task_info(task, flavor, *info, *count) */
		{
			uint32_t *buf = malloc((1 + DARWIN_TASK_INFO_MAX) * 4, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			uint32_t room;
			int kr;

			a = m->size >= 40 ? rd32(d, 32) : 0;
			room = m->size >= 40 ? MIN(rd32(d, 36), DARWIN_TASK_INFO_MAX) : 0;
			if (darwin_debug >= 2)
				printf("darwinator: task_info flavor %u count %u\n", a, room);
			if (a == 17) {					/* TASK_DYLD_INFO: all_image_info_addr (u64), size (u64), format (int) 1 = the 64 bit layout; a caller may leave the format out (count 4) */
				struct ktask *dt = kt_get(p, false);

				kr = room < 4 ? KERN_INVALID_ARGUMENT : KERN_SUCCESS;
				if (kr == 0) {
					if (dt != NULL) { memcpy(buf + 1, &dt->dyld_addr, 8); memcpy(buf + 3, &dt->dyld_size, 8); }
					buf[5] = 1;
					buf[0] = room >= 5 ? 5 : 4;
				}
			} else
				kr = darwin_task_info(p, a, room, buf + 1, &buf[0], darwin_task_suspend_count(p));
			mig_reply_data(m, id, kr, buf, kr == 0 ? (buf[0] + 1) * 4 : 0);
			free(buf, M_DARWIN_IPC);
		}
		return (true);
	case 204:					/* host_processor_info(host, flavor, *processor_count, *info (out of line), *count) */
		{
			uint32_t *info = NULL, words = 0, cpus = 0;
			struct kmsg *r;
			uint8_t *rd;
			int kr;

			if (dest->kind != KP_HOST) return (false);
			if (m->reply.port == NULL || m->reply.port->dead)
				return (true);
			kr = darwin_processor_info(m->size >= 36 ? rd32(d, 32) : 0, &cpus, &info, &words);
			if (kr != 0) { mig_reply_data(m, id, kr, NULL, 0); return (true); }
			r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->data = rd = malloc(60, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->size = 60;
			wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
			wr32(rd, 4, 60); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
			r->ool[0].type = 1; r->ool[0].off = 28; r->ool[0].size = words * 4; r->ool[0].data = (uint8_t *)info;
			r->nool = 1;
			wr32(rd, 28 + 12, words * 4); rd[28 + 11] = 1;
			wr32(rd, 52, cpus); wr32(rd, 56, words);
			MQ_ENQ(&m->reply.port->q, r);
			m->reply.port->qn++; kq_post(m->reply.port);
			mq_wake(m->reply.port);
			return (true);
		}
	case 213:					/* processor_set_default(host, *set_name) */
	case 420:					/* host_processor_set_priv(host_priv, set_name, *set): root only */
		{
			struct kport *ps;

			if (dest->kind != KP_HOST) return (false);
			if (id != 213 && td->td_ucred->cr_uid != 0) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			ps = kp_new(KP_PSET);
			ps->kpid = id == 420;			/* the control port; without it the name port */
			mig_reply(t, m, id, 0, ps, NULL, 0, NULL, 0);
			kp_unref(ps);
			return (true);
		}
	case 4005:					/* processor_set_tasks(set, *tasks[], *count) */
	case 4009:
		{
			struct kport **arr;
			struct proc *tp;
			pid_t *pids;
			int i, npid = 0, cap;

			if (dest->kind != KP_PSET) return (false);
			if (dest->kpid == 0) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			cap = 4096;
			pids = malloc(cap * sizeof(*pids), M_DARWIN_IPC, M_WAITOK);
			sx_slock(&allproc_lock);
			FOREACH_PROC_IN_SYSTEM(tp) {
				PROC_LOCK(tp);
				if (tp->p_state == PRS_NORMAL && (tp->p_flag & P_KPROC) == 0 && npid < cap && p_cansee(td, tp) == 0)
					pids[npid++] = tp->p_pid;
				PROC_UNLOCK(tp);
			}
			sx_sunlock(&allproc_lock);
			arr = malloc(MAX(npid, 1) * sizeof(*arr), M_DARWIN_IPC, M_WAITOK);
			for (i = 0; i < npid; i++) {
				struct proc *q = pfind(pids[i]);

				arr[i] = NULL;
				if (q == NULL)
					continue;
				PROC_UNLOCK(q);
				arr[i] = kp_new(KP_TASK); arr[i]->kp = q; arr[i]->kpid = pids[i];
			}
			mig_reply(t, m, id, 0, NULL, NULL, 0, arr, npid);
			for (i = 0; i < npid; i++)
				if (arr[i] != NULL)
					kp_unref(arr[i]);
			free(arr, M_DARWIN_IPC);
			free(pids, M_DARWIN_IPC);
			return (true);
		}
	case 200:					/* host_info(host, flavor, *info, *count): HOST_BASIC_INFO (1), HOST_SCHED_INFO (3), HOST_PRIORITY_INFO (5): the values of a Mac (tools/macprobe) */
		a = m->size >= 40 ? rd32(d, 32) : 0;
		if (a == 3 || a == 5 || a == 7 || a == 8) {
			uint32_t buf[1 + 8];

			memset(buf, 0, sizeof(buf));
			if (a == 3) { buf[0] = 2; buf[1] = 10; buf[2] = 10; }					/* min_timeout, min_quantum */
			else if (a == 5) {
				static const uint32_t pri[8] = { 80, 80, 64, 31, 0, 0, 0, 79 };	/* kernel, system, server, user, depress, idle, minimum, maximum */

				buf[0] = 8; memcpy(&buf[1], pri, sizeof(pri));
			}							/* flavors 7 and 8: success, nothing to report (count 0) */
			mig_reply_data(m, id, 0, buf, (buf[0] + 1) * 4);
			return (true);
		}
		if (a != 1) { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
		{
			uint32_t buf[1 + 12];
			uint64_t mem = (uint64_t)ptoa((uint64_t)physmem);

			memset(buf, 0, sizeof(buf));
			buf[0] = 12; buf[1] = (uint32_t)mp_ncpus; buf[2] = (uint32_t)mp_ncpus; buf[3] = (uint32_t)MIN(mem, (uint64_t)INT32_MAX + 1);
#if defined(__amd64__)
			buf[4] = 7;			/* CPU_TYPE_X86: what host_info says on an Intel Mac (not the 64 bit type) */
			buf[5] = darwin_cpuinfo()->cpuid_cpu_subtype;	/* as hw.cpusubtype: 8, CPU_SUBTYPE_X86_64_H (Haswell), makes dyld choose the x86_64h cache */
#else
			buf[4] = 0x0100000c;		/* CPU_TYPE_ARM64 */
#endif
			buf[6] = 1;			/* cpu_threadtype */
			buf[7] = buf[8] = (uint32_t)(mp_ncores > 0 ? mp_ncores : mp_ncpus);	/* physical, logical */
			buf[9] = buf[10] = (uint32_t)mp_ncpus;
			memcpy(&buf[11], &mem, 8);
			mig_reply_data(m, id, 0, buf, sizeof(buf));
		}
		return (true);
	case 216: case 219:				/* host_statistics / host_statistics64(host, flavor, *info, *count) */
		{
			uint32_t buf[1 + 40];
			uint64_t q[16];
			int cnt = 0, i;

			a = m->size >= 40 ? rd32(d, 32) : 0;
			memset(buf, 0, sizeof(buf));
			if (a == 4 && id == 219) {			/* HOST_VM_INFO64: vm_statistics64, 38 ints */
				uint32_t *v = buf + 1;
				uint64_t w[9] = { VM_CNT_FETCH(v_zfod), 0, VM_CNT_FETCH(v_vnodepgsin), VM_CNT_FETCH(v_vnodepgsout), VM_CNT_FETCH(v_vm_faults), VM_CNT_FETCH(v_cow_faults), 0, 0, 0 };

				v[0] = vm_free_count(); v[1] = (uint32_t)physmem - vm_free_count() - vm_wire_count(); v[2] = 0; v[3] = vm_wire_count();
				memcpy(v + 4, w, sizeof(w));			/* zero_fill, reactivations, pageins, pageouts, faults, cow_faults, lookups, hits, purges */
				cnt = 38;
			} else if (a == 2 && id == 216) {			/* HOST_VM_INFO: vm_statistics, 15 ints */
				uint32_t *v = buf + 1;

				v[0] = vm_free_count(); v[1] = (uint32_t)physmem - vm_free_count() - vm_wire_count(); v[2] = 0; v[3] = vm_wire_count();
				v[4] = (uint32_t)VM_CNT_FETCH(v_zfod); v[6] = (uint32_t)VM_CNT_FETCH(v_vnodepgsin); v[7] = (uint32_t)VM_CNT_FETCH(v_vnodepgsout);
				v[8] = (uint32_t)VM_CNT_FETCH(v_vm_faults); v[9] = (uint32_t)VM_CNT_FETCH(v_cow_faults);
				cnt = 15;
			} else if (a == 3) {					/* HOST_CPU_LOAD_INFO: ticks user, system, idle, nice */
				memset(q, 0, sizeof(q));
				CPU_FOREACH(i) {
					struct pcpu *pc = pcpu_find(i);

					if (pc == NULL)
						continue;
					q[0] += pc->pc_cp_time[CP_USER] + 0; q[1] += pc->pc_cp_time[CP_SYS] + pc->pc_cp_time[CP_INTR];
					q[2] += pc->pc_cp_time[CP_IDLE]; q[3] += pc->pc_cp_time[CP_NICE];
				}
				for (i = 0; i < 4; i++)
					buf[1 + i] = darwin_ticks(q[i]);
				cnt = 4;
			} else { mig_reply_data(m, id, KERN_INVALID_ARGUMENT, NULL, 0); return (true); }
			buf[0] = (uint32_t)cnt;
			mig_reply_data(m, id, 0, buf, (cnt + 1) * 4);
		}
		return (true);
	case 202:					/* _host_page_size(host, *page_size: 8 bytes) */
		{
			uint64_t ps = PAGE_SIZE;

			mig_reply_data(m, id, 0, &ps, 8);
		}
		return (true);
	default:
		(void)b;
		return (false);
	}
}

/*
 * The bootstrap port: libxpc and the libraries send their requests to launchd here as XPC messages ("@XPC", version 5, then a dictionary: type 0xf000, size, count, and for each
 * entry the key (a C string padded to 4) and the value (a type word and the data)).  The request of a look-up has the keys handle, instance, flags, name, type, targetpid and
 * domain-port, and the message id 0xcf.  The kernel answers as a launchd without any service: an empty dictionary, which libxpc reads as "unknown service".
 */
static void
bootstrap_server(struct thread *td, struct ktask *t, struct kport *dest, struct kmsg *m)
{
	uint32_t i, n = MIN(m->size, 256);
	struct kmsg *r;
	struct kport *rp = m->reply.port;
	uint8_t *rd;

	(void)t; (void)dest;
	if (darwin_debug >= 1) {
		printf("darwinator: %s[%d]: message to the bootstrap port: id %#x size %u bits %#x:", td->td_proc->p_comm, td->td_proc->p_pid, rd32(m->data, 20), m->size, rd32(m->data, 0));
		for (i = 0; i < n; i += 4)
			printf(" %08x", rd32(m->data, i));
		printf("\n");
	}
	if (rp == NULL || rp->dead)
		return;
	/* an empty dictionary for the look-up (0xcf); the routines 0x320-0x325 (check-in and registration) get {"error": ESRCH}, which libxpc reports to the caller instead of aborting */
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = rd = malloc(64, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	wr32(rd, 0, MM_MOVE_SEND_ONCE);
	wr32(rd, 20, 0x20000000);				/* the id of an XPC reply */
	wr32(rd, 24, 0x40585043);				/* "CPX@" */
	wr32(rd, 28, 5);					/* version */
	wr32(rd, 32, 0xf000);					/* a dictionary ... */
	if ((rd32(m->data, 20) & 0xfff) >= 0x320) {
		r->size = 64;
		wr32(rd, 36, 24);				/* ... of 24 bytes ... */
		wr32(rd, 40, 1);				/* ... with one entry: */
		memcpy(rd + 44, "error", 6);			/* the key, padded to 8 */
		wr32(rd, 52, 0x3000);				/* int64 */
		wr32(rd, 56, 3);				/* ESRCH */
	} else {
		r->size = 44;
		wr32(rd, 36, 4);
		wr32(rd, 40, 0);
	}
	wr32(rd, 4, r->size);
	MQ_ENQ(&rp->q, r);
	rp->qn++; kq_post(rp);
	mq_wake(rp);
}


/*
 * The IOKit side of the kernel: the routines of the subsystem "iokit" (device.defs, 2800..2890) over the registry of ioreg.c, which libIOKit of the Mac sends to
 * the port of host_get_io_main.  The kernel makes the platform, the power root domain, the network and the volumes of the system as darwinator presents it; the
 * hardware of the machine (disks, USB, battery, display) is published by ioregd through sysctl kern.darwinator.ioreg.  A request that is not understood fails
 * (and is logged at kern.darwinator.debug >= 1).
 */
#define	IO_KEY_KERNEL	(1ULL << 63)		/* keys of the kernel's own nodes; a publisher's keys are below */
#define	IO_K(n)		(IO_KEY_KERNEL | (n))
#define	IO_DEPTH	24

enum { IO_ENTRY, IO_CONN, IO_ITER, IO_WALK, IO_NOTE, IO_INTEREST };
struct io_frame { uint64_t *ids; int n, pos; };
struct ioobj {
	int			type;
	const struct darwinator_uc_provider *prov;	/* IO_CONN of a driver's user client */
	void			*cookie;
	uint64_t		node;			/* IO_ENTRY, IO_CONN, IO_INTEREST */
	uint64_t		*ids;			/* IO_ITER, IO_NOTE: what is left to give */
	int			n, pos, cap;
	int			plane;			/* IO_WALK: IORegistryCreateIterator */
	uint32_t		opts;
	uint64_t		cur;
	struct io_frame		frame[IO_DEPTH];
	int			depth;
	struct iotree		*match;			/* IO_NOTE */
	uint32_t		ntype;			/* the type in the message: 100 publish, 101 matched, 102 terminated; 0 for an interest in general */
	bool			armed, general;
	struct kport		*wake, *self;
	uint64_t		ref[8];
	uint64_t		power_ref;		/* IO_INTEREST in the root domain's power state: the id that IOAllowPowerChange gives back */
	bool			power_wait;		/* ... and has not yet */
	LIST_ENTRY(ioobj)	link;			/* IO_NOTE and IO_INTEREST: who is told */
};
static LIST_HEAD(, ioobj) io_watchers = LIST_HEAD_INITIALIZER(io_watchers);
static bool io_ready;
static struct nxnu_ioif io_netif[8];
static int io_nnetif;

/* the driver that serves a class of user clients (darwinator_uc.h) and how many connections it holds */
static const struct darwinator_uc_provider *io_prov;
static u_int io_prov_open;

static void
io_obj_free(struct ioobj *o)
{
	int i;

	if (o == NULL)
		return;
	if (o->type == IO_NOTE || o->type == IO_INTEREST)
		LIST_REMOVE(o, link);
	if (o->prov != NULL) {
		o->prov->close(o->cookie);
		atomic_subtract_int(&io_prov_open, 1);
	}
	if (o->wake != NULL)
		kp_unref(o->wake);
	for (i = 0; i < o->depth; i++)
		free(o->frame[i].ids, M_DARWIN_IPC);
	free(o->ids, M_DARWIN_IPC);
	ior_tree_free(o->match);
	free(o, M_DARWIN_IPC);
}

static struct kport *
io_new_obj(int type, uint64_t node)
{
	struct kport *p = kp_new(KP_IOOBJ);
	struct ioobj *o = malloc(sizeof(*o), M_DARWIN_IPC, M_WAITOK | M_ZERO);

	o->type = type; o->node = node; o->self = p;
	p->io = o;
	return (p);
}

static void
io_obj_add(struct ioobj *o, uint64_t id)
{
	if (o->pos > 0 && o->pos == o->n)
		o->pos = o->n = 0;
	if (o->n == o->cap) {
		int cap = o->cap ? o->cap * 2 : 8;

		o->ids = realloc(o->ids, (size_t)cap * sizeof(*o->ids), M_DARWIN_IPC, M_WAITOK);
		o->cap = cap;
	}
	o->ids[o->n++] = id;
}

/* ---- notifications (IOUserClient.cpp of xnu: IOServiceUserNotification, IOServiceMessageUserNotification) ---- */

/* the message of kOSNotificationMessageID to the wake port; the local port is the notification itself (libIOKit reads it as the iterator) */
static void
io_ping(struct ioobj *o, struct kport *provider, uint32_t type, const void *content, size_t clen)
{
	struct kport *w = o->wake;
	struct kmsg *r;
	uint8_t *d;
	size_t hdr, size;

	if (darwin_debug >= 1)
		printf("darwinator: IOKit: notification type %u to port %p (dead %d set %p)\n", type, w, w != NULL ? (int)w->dead : -1, w != NULL ? w->set : NULL);
	if (w == NULL || w->dead)
		return;
	hdr = provider != NULL ? 40 : 24;		/* with a provider: body (count 1) and a port descriptor */
	size = hdr + 8 + sizeof(o->ref) + clen;
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = d = malloc(size, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->size = size;
	wr32(d, 0, 19 /* COPY_SEND */ | (MM_MOVE_SEND << 8) | (provider != NULL ? MACH_MSGH_BITS_COMPLEX : 0));
	wr32(d, 4, size);
	wr32(d, 20, 53);				/* kOSNotificationMessageID */
	if (provider != NULL) {
		wr32(d, 24, 1);
		d[28 + 10] = MM_MOVE_SEND; d[28 + 11] = 0;
		r->carry[0].port = provider; provider->refs++; r->carry[0].disp = MM_MOVE_SEND; r->carry[0].nameoff = 28;
		r->ncarry = 1;
	}
	wr32(d, hdr, provider != NULL ? 1096 : 0);	/* OSNotificationHeader64.size */
	wr32(d, hdr + 4, type);
	memcpy(d + hdr + 8, o->ref, sizeof(o->ref));
	if (clen > 0)
		memcpy(d + hdr + 8 + sizeof(o->ref), content, clen);
	r->reply.port = o->self; o->self->refs++; r->reply.disp = MM_MOVE_SEND;
	MQ_ENQ(&w->q, r);
	w->qn++; kq_post(w);
	mq_wake(w);
}

static void
io_published(struct ior_node *node)
{
	struct ioobj *o;

	LIST_FOREACH(o, &io_watchers, link) {
		if (o->type != IO_NOTE || o->ntype == 102 || !ior_match(node, ior_tree_root(o->match)))
			continue;
		io_obj_add(o, node->id);
		if (o->armed) { o->armed = false; io_ping(o, NULL, o->ntype, NULL, 0); }
	}
}

/* an interest message: IOServiceInterestContent64 (the type, the argument) */
static void
io_interest(uint64_t id, uint32_t msg, uint64_t arg)
{
	struct ioobj *o;
	uint8_t c[12];

	memcpy(c, &msg, 4); memcpy(c + 4, &arg, 8);
	LIST_FOREACH(o, &io_watchers, link) {
		struct kport *prov;

		if (o->type != IO_INTEREST || o->node != id || !o->general)
			continue;
		prov = io_new_obj(IO_ENTRY, id);
		io_ping(o, prov, 160 /* kIOServiceMessageNotificationType */, c, sizeof(c));
		kp_unref(prov);
	}
}

/*
 * Sleep and wake (IOKit/POWER.md).  A program that called IORegisterForSystemPower has an interest in "IOAppPowerStateInterest" of IOPMrootDomain.  Before FreeBSD
 * suspends (power_suspend_early: userland still runs) each one gets kIOMessageSystemWillSleep and the suspend waits for IOAllowPowerChange, 30 s at most, as XNU;
 * after the resume they get WillPowerOn and HasPoweredOn.  There is no idle sleep, so kIOMessageCanSystemSleep is never asked.
 */
#define	IOPM_WILL_SLEEP		0xe0000280u
#define	IOPM_WILL_POWER_ON	0xe0000320u
#define	IOPM_HAS_POWERED_ON	0xe0000300u
static uint64_t io_power_seq;
static eventhandler_tag io_suspend_tag, io_resume_tag;

static void
io_power_send(uint32_t msg, bool wait)
{
	struct ioobj *o;
	uint8_t c[12];

	memcpy(c, &msg, 4);
	LIST_FOREACH(o, &io_watchers, link) {
		struct kport *prov;

		if (o->type != IO_INTEREST || o->power_ref == 0 || o->wake == NULL || o->wake->dead)
			continue;
		memcpy(c + 4, &o->power_ref, 8);
		o->power_wait = wait;
		prov = io_new_obj(IO_ENTRY, o->node);
		io_ping(o, prov, 160 /* kIOServiceMessageNotificationType */, c, sizeof(c));
		kp_unref(prov);
	}
}

static void
io_power_suspend(void *arg __unused)
{
	struct ioobj *o;
	time_t end = time_uptime + 30;
	int pending;

	sx_xlock(&km_sx);
	io_power_send(IOPM_WILL_SLEEP, true);
	do {
		pending = 0;
		LIST_FOREACH(o, &io_watchers, link)
			if (o->type == IO_INTEREST && o->power_wait && o->wake != NULL && !o->wake->dead)
				pending++;
		if (pending != 0)
			sx_sleep(&io_power_seq, &km_sx, 0, "iopmslp", hz / 2);
	} while (pending != 0 && time_uptime < end);
	if (pending != 0)
		printf("darwinator: IOPMrootDomain: sleep: %d program(s) did not answer in 30 s\n", pending);
	sx_xunlock(&km_sx);
}

static void
io_power_resume(void *arg __unused)
{
	sx_xlock(&km_sx);
	io_power_send(IOPM_WILL_POWER_ON, false);
	io_power_send(IOPM_HAS_POWERED_ON, false);
	sx_xunlock(&km_sx);
}

/* kPMAllowPowerChange, kPMCancelPowerChange of the root domain's user client (km_sx is held) */
void
darwin_power_ack(uint64_t ref)
{
	struct ioobj *o;

	LIST_FOREACH(o, &io_watchers, link)
		if (o->type == IO_INTEREST && o->power_ref == ref)
			o->power_wait = false;
	wakeup(&io_power_seq);
}

static void
io_terminate(uint64_t key)
{
	uint64_t *gone = malloc(IOR_MAXNODES * sizeof(*gone), M_DARWIN_IPC, M_WAITOK);
	int i, n = ior_terminate(key, gone, IOR_MAXNODES);

	for (i = 0; i < n; i++) {
		struct ior_node *node = ior_by_id(gone[i]);
		struct ioobj *o;

		if (node == NULL)
			continue;
		io_interest(node->id, 0xe0000010u /* kIOMessageServiceIsTerminated */, 0);
		LIST_FOREACH(o, &io_watchers, link) {
			bool m;

			if (o->type != IO_NOTE || o->ntype != 102)
				continue;
			node->terminated = false;			/* matched as it was */
			m = ior_match(node, ior_tree_root(o->match));
			node->terminated = true;
			if (!m)
				continue;
			io_obj_add(o, node->id);
			if (o->armed) { o->armed = false; io_ping(o, NULL, 102, NULL, 0); }
		}
	}
	free(gone, M_DARWIN_IPC);
}

/* ---- the nodes of the kernel ---- */

static void
io_add(uint64_t key, uint64_t service, uint64_t power, uint64_t tree, const char *name, const char *cls, struct iob *b)
{
	uint64_t par[IOR_NPLANES] = { service, power, tree, 0 };
	uint8_t empty[16];
	struct iob e;
	struct ior_node *n;
	bool isnew;

	if (b == NULL) { iob_init(&e, empty, sizeof(empty)); iob_dict(&e, 0, true); b = &e; }
	n = ior_put(key, par, name, cls, NULL, b->b, b->n, &isnew);
	if (n == NULL)
		printf("darwinator: IOKit: node %s was not made\n", name);
	else if (isnew)
		io_published(n);
}

/* The GPU: Apple's Metal asks for IOAccelerator services, reads MetalPluginName / MetalPluginClassName and loads that driver
 * bundle.  PearMetalDriver (github.com/pearOS-bsd/Metal), or the bundle of the driver that registered as provider. */
static void
io_gpu_node(void)
{
	const struct darwinator_uc_provider *p = io_prov;
	uint8_t buf[256];
	struct iob b;

	iob_init(&b, buf, sizeof(buf));
	iob_dict(&b, 2, true);
	iob_key(&b, "MetalPluginName"); iob_str(&b, p != NULL ? p->plugin : "PearMetalDriver", false);
	iob_key(&b, "MetalPluginClassName"); iob_str(&b, p != NULL ? p->plugin_class : "PearMTLDevice", true);
	io_add(IO_K(IOR_KEY_GPU), IO_K(IOR_KEY_PLATFORM), 0, 0, "pear-gpu", "IOAccelerator", &b);
}

int
darwinator_uc_register(const struct darwinator_uc_provider *p)
{
	int error = 0;

	sx_xlock(&km_sx);
	if (io_prov != NULL)
		error = EBUSY;
	else {
		io_prov = p;
		io_gpu_node();
	}
	sx_xunlock(&km_sx);
	return (error);
}

int
darwinator_uc_unregister(const struct darwinator_uc_provider *p)
{
	int error = 0;

	sx_xlock(&km_sx);
	if (io_prov != p)
		error = ENOENT;
	else if (io_prov_open != 0)
		error = EBUSY;
	else {
		io_prov = NULL;
		io_gpu_node();
	}
	sx_xunlock(&km_sx);
	return (error);
}

/* a value of the loader's environment (SMBIOS), "" when there is none */
static void
io_kenv(const char *name, char *out, size_t len)
{
	char *v = kern_getenv(name);

	strlcpy(out, v != NULL ? v : "", len);
	freeenv(v);
}

static void
io_platform(uint8_t *buf, size_t len)
{
	char uuid[64], serial[64], product[64], maker[64];
	struct iob b;

	io_kenv("smbios.system.uuid", uuid, sizeof(uuid));
	io_kenv("smbios.system.serial", serial, sizeof(serial));
	io_kenv("smbios.system.product", product, sizeof(product));
	io_kenv("smbios.system.maker", maker, sizeof(maker));
	if (product[0] == 0) strlcpy(product, "VirtualMac", sizeof(product));
	if (uuid[0] == 0)			/* no SMBIOS value: the host id of this installation */
		strlcpy(uuid, prison0.pr_hostuuid, sizeof(uuid));
	for (char *p = uuid; *p != 0; p++) *p = toupper(*p);
	iob_init(&b, buf, len);
	iob_dict(&b, serial[0] != 0 ? 5 : 4, true);
	iob_key(&b, "IOPlatformUUID"); iob_str(&b, uuid, false);
	if (serial[0] != 0) { iob_key(&b, "IOPlatformSerialNumber"); iob_str(&b, serial, false); }
	iob_key(&b, "model"); iob_data(&b, product, strlen(product) + 1, false);
	iob_key(&b, "manufacturer"); iob_data(&b, maker, strlen(maker) + 1, false);
	iob_key(&b, "compatible"); iob_data(&b, product, strlen(product) + 1, true);
	io_add(IO_K(IOR_KEY_PLATFORM), IO_K(IOR_KEY_ROOT), 0, IO_K(IOR_KEY_ROOT), product, "IOPlatformExpertDevice", &b);
}

/*
 * The volumes of the system as darwinator's statfs presents them to Mac programs (syscalls_event.c): the APFS container disk3 with its volumes, the device
 * numbers the ones that statfs gives for their mount points (16777231 = 1,15 for "/"), the content the GPT types of APFS and of an EFI system partition.  The
 * disks of the machine itself (disk0 ...) are published by ioregd next to it.
 */
static const struct io_media { const char *bsd, *name; int parent, minor; const char *content; } io_media[] = {
	{ "disk3", "AppleAPFSMedia", -1, 4, "EF57347C-0000-11AA-AA11-00306543ECAC" },
	{ "disk3s4s1", "Macintosh HD", 0, 15, "41504653-0000-11AA-AA11-00306543ECAC" },
	{ "disk3s1", "Data", 0, 9, "41504653-0000-11AA-AA11-00306543ECAC" },
	{ "disk3s2", "Preboot", 0, 10, "41504653-0000-11AA-AA11-00306543ECAC" },
	{ "disk3s3", "Recovery", 0, 11, "41504653-0000-11AA-AA11-00306543ECAC" },
	{ "disk3s4", "Untitled", 0, 12, "41504653-0000-11AA-AA11-00306543ECAC" },
	{ "disk3s5", "Update", 0, 14, "41504653-0000-11AA-AA11-00306543ECAC" },
	{ "disk3s6", "VM", 0, 13, "41504653-0000-11AA-AA11-00306543ECAC" },
	{ "efiesp", "EFI System Partition", -1, 2, "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" },
};

static void
io_protocol(struct iob *b, bool last)
{
	iob_key(b, "Protocol Characteristics"); iob_dict(b, 2, last);
	iob_key(b, "Physical Interconnect"); iob_str(b, "Virtual Interface", false);
	iob_key(b, "Physical Interconnect Location"); iob_str(b, "Internal", true);
}

static void
io_system_volumes(uint8_t *buf, size_t len)
{
	struct mount *mp = rootvnode != NULL ? rootvnode->v_mount : NULL;
	uint64_t size = mp != NULL ? (uint64_t)mp->mnt_stat.f_blocks * mp->mnt_stat.f_bsize : 0;	/* the volumes share the container */
	struct iob b;
	int i;

	iob_init(&b, buf, len);
	iob_dict(&b, 2, true);
	io_protocol(&b, false);
	iob_key(&b, "Device Characteristics"); iob_dict(&b, 1, true);
	iob_key(&b, "Product Name"); iob_str(&b, "APPLE SSD", true);
	io_add(IO_K(100), IO_K(IOR_KEY_PLATFORM), 0, 0, "APPLE SSD", "IOBlockStorageDevice", &b);
	for (i = 0; i < (int)nitems(io_media); i++) {
		const struct io_media *m = &io_media[i];
		bool whole = m->parent < 0 && strcmp(m->bsd, "disk3") == 0;

		iob_init(&b, buf, len);
		iob_dict(&b, 16, true);
		iob_key(&b, "BSD Name"); iob_str(&b, m->bsd, false);
		iob_key(&b, "BSD Major"); iob_num(&b, 1, 32, false);
		iob_key(&b, "BSD Minor"); iob_num(&b, m->minor, 32, false);
		iob_key(&b, "BSD Unit"); iob_num(&b, 3, 32, false);
		iob_key(&b, "Content"); iob_str(&b, m->content, false);
		iob_key(&b, "Content Hint"); iob_str(&b, m->content, false);
		iob_key(&b, "Preferred Block Size"); iob_num(&b, 4096, 64, false);
		iob_key(&b, "Size"); iob_num(&b, size, 64, false);
		iob_key(&b, "Removable"); iob_bool(&b, false, false);
		iob_key(&b, "Ejectable"); iob_bool(&b, false, false);
		iob_key(&b, "Writable"); iob_bool(&b, true, false);
		iob_key(&b, "Leaf"); iob_bool(&b, !whole, false);
		iob_key(&b, "Whole"); iob_bool(&b, whole, false);
		iob_key(&b, "Open"); iob_bool(&b, false, false);
		iob_key(&b, "IOMediaIcon"); iob_dict(&b, 2, false);
		iob_key(&b, "CFBundleIdentifier"); iob_str(&b, "com.apple.iokit.IOStorageFamily", false);
		iob_key(&b, "IOBundleResourceFile"); iob_str(&b, "Internal.icns", true);
		io_protocol(&b, true);
		io_add(IO_K(101 + i), m->parent < 0 ? IO_K(100) : IO_K(101 + m->parent), 0, 0, m->name, "IOMedia", &b);
	}
}

/* the interfaces that are there now: one IOEthernetController with its IOEthernetInterface each, with the properties configd reads */
static void
io_net_sync(void)
{
	struct nxnu_ioif now[8];
	int i, j, n;
	uint8_t buf[768];
	struct iob b;

	n = nxnu_io_ifaces(now, 8);
	for (i = 0; i < io_nnetif; i++) {
		for (j = 0; j < n && strcmp(now[j].name, io_netif[i].name) != 0; j++)
			;
		if (j == n)
			io_terminate(IO_K(0x1000 + 2 * (uint64_t)io_netif[i].index));
	}
	for (i = 0; i < n; i++) {
		struct nxnu_ioif *f = &now[i];
		uint64_t ctl = IO_K(0x1000 + 2 * (uint64_t)f->index);

		for (j = 0; j < io_nnetif && memcmp(&io_netif[j], f, sizeof(*f)) != 0; j++)
			;
		if (j < io_nnetif)
			continue;
		iob_init(&b, buf, sizeof(buf));
		iob_dict(&b, 3, true);
		iob_key(&b, "IOBuiltin"); iob_bool(&b, true, false);
		iob_key(&b, "IOModel"); iob_str(&b, "Ethernet", false);
		iob_key(&b, "IOLocation"); iob_str(&b, "", true);
		io_add(ctl, IO_K(IOR_KEY_PLATFORM), 0, 0, "Ethernet Controller", "IOEthernetController", &b);
		iob_init(&b, buf, sizeof(buf));
		iob_dict(&b, 15, true);
		iob_key(&b, "BSD Name"); iob_str(&b, f->name, false);
		iob_key(&b, "IOInterfaceNamePrefix"); iob_str(&b, f->prefix, false);
		iob_key(&b, "IOInterfaceType"); iob_num(&b, 6, 8, false);
		iob_key(&b, "IOInterfaceUnit"); iob_num(&b, f->unit, 64, false);
		iob_key(&b, "IOPrimaryInterface"); iob_bool(&b, f->primary, false);
		iob_key(&b, "IOBuiltin"); iob_bool(&b, true, false);
		iob_key(&b, "IOMACAddress"); iob_data(&b, f->mac, 6, false);
		iob_key(&b, "IOLocation"); iob_str(&b, "", false);
		iob_key(&b, "IOMaxTransferUnit"); iob_num(&b, f->mtu, 32, false);
		iob_key(&b, "IOInterfaceFlags"); iob_num(&b, f->flags, 16, false);
		iob_key(&b, "IOInterfaceState"); iob_num(&b, 3, 32, false);
		iob_key(&b, "IOControllerEnabled"); iob_bool(&b, true, false);
		iob_key(&b, "IOLinkActiveCount"); iob_num(&b, 0, 32, false);
		iob_key(&b, "IOMediaAddressLength"); iob_num(&b, 6, 8, false);
		iob_key(&b, "IOMediaHeaderLength"); iob_num(&b, 14, 8, true);
		io_add(IO_K(0x1001 + 2 * (uint64_t)f->index), ctl, 0, 0, f->name, "IOEthernetInterface", &b);
	}
	memcpy(io_netif, now, sizeof(now[0]) * n);
	io_nnetif = n;
}

/* IOHIDSystem: the parameters that IOHIDGetParameter reads (IOKitUser IOEventStatusAPI.c), with the values of a Mac nobody has changed */
static void
io_hidsystem(char *buf, size_t cap)
{
	static const struct { const char *key; uint32_t v; int bits; } par[] = {
		{ "HIDClickTime", 500000000, 64 }, { "HIDKeyRepeat", 83333333, 64 }, { "HIDInitialKeyRepeat", 500000000, 64 },
		{ "HIDMouseAcceleration", 45056, 64 }, { "HIDPointerAcceleration", 45056, 64 }, { "HIDTrackpadAcceleration", 45056, 64 },
		{ "HIDScrollAcceleration", 20480, 32 }, { "HIDMouseScrollAcceleration", 20480, 32 }, { "HIDTrackpadScrollAcceleration", 20480, 32 },
		{ "HIDPointerButtonMode", 2, 32 }, { "HIDFKeyMode", 0, 32 }, { "HIDF12EjectDelay", 250, 32 }, { "EjectDelay", 0, 32 },
		{ "HIDSlowKeysDelay", 0, 32 }, { "HIDStickyKeysDisabled", 0, 32 }, { "HIDStickyKeysOn", 0, 32 },
		{ "HIDStickyKeysShiftToggles", 0, 32 }, { "HIDMouseKeysOptionToggles", 0, 32 },
	};
	struct iob b;
	u_int i;

	iob_init(&b, buf, cap);
	iob_dict(&b, 2, true);
	iob_key(&b, "IOClass"); iob_str(&b, "IOHIDSystem", false);
	iob_key(&b, "HIDParameters"); iob_dict(&b, nitems(par) + 2, true);
	iob_key(&b, "HIDDefaultParameters"); iob_bool(&b, true, false);
	iob_key(&b, "HIDClickSpace"); iob_array(&b, 2, false); iob_num(&b, 0, 32, false); iob_num(&b, 0, 32, true);
	for (i = 0; i < nitems(par); i++) {
		iob_key(&b, par[i].key);
		iob_num(&b, par[i].v, par[i].bits, i == nitems(par) - 1);
	}
	io_add(IO_K(10), IO_K(IOR_KEY_RESOURCES), 0, 0, "IOHIDSystem", "IOHIDSystem", &b);
}

/* the registry is made at the first use (the root file system is there) */
static void
io_init(void)
{
	uint8_t *buf;
	struct iob b;

	if (io_ready) {
		io_net_sync();
		return;
	}
	io_ready = true;
	buf = malloc(2048, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	io_add(IO_K(IOR_KEY_ROOT), 0, 0, 0, "Root", "IORegistryEntry", NULL);
	io_platform(buf, 2048);
	io_add(IO_K(IOR_KEY_RESOURCES), IO_K(IOR_KEY_PLATFORM), 0, 0, "IOResources", "IOResources", NULL);
	io_hidsystem(buf, 2048);
	io_add(IO_K(11), IO_K(IOR_KEY_RESOURCES), 0, 0, "IOSurfaceRoot", "IOSurfaceRoot", NULL);
	/* the key store of the Mac (AppleKeyStore.kext): libaks / AppleKeyStore.framework opens it and calls its methods; src/applekeystore.c */
	io_add(IO_K(12), IO_K(IOR_KEY_RESOURCES), 0, 0, "AppleKeyStore", "AppleKeyStore", NULL);
	io_add(IO_K(13), IO_K(IOR_KEY_RESOURCES), 0, 0, "IONetworkStack", "IONetworkStack", NULL);
	/* the GPU: Apple's Metal asks for IOAccelerator services, reads MetalPluginName / MetalPluginClassName and loads that driver bundle (github.com/pearOS-bsd/Metal) */
	io_gpu_node();
	/* the power planes of a Mac: IORootParent, IOPowerConnection, IOPMrootDomain (IOKit/POWER.md) */
	iob_init(&b, buf, 2048);
	iob_dict(&b, 6, true);
	iob_key(&b, "IOUserClientClass"); iob_str(&b, "RootDomainUserClient", false);
	iob_key(&b, "IOSleepSupported"); iob_bool(&b, true, false);
	iob_key(&b, "System Capabilities"); iob_num(&b, 15, 32, false);
	iob_key(&b, "IOPMUserIsActive"); iob_bool(&b, true, false);
	iob_key(&b, "SleepDisabled"); iob_bool(&b, false, false);
	iob_key(&b, "IOPowerManagement"); iob_dict(&b, 3, true);
	iob_key(&b, "CurrentPowerState"); iob_num(&b, 4, 32, false);
	iob_key(&b, "MaxPowerState"); iob_num(&b, 4, 32, false);
	iob_key(&b, "CapabilityFlags"); iob_num(&b, 2, 32, true);
	io_add(IO_K(20), IO_K(IOR_KEY_PLATFORM), 0, 0, "IOPMrootDomain", "IOPMrootDomain", &b);
	io_add(IO_K(21), IO_K(20), IO_K(IOR_KEY_ROOT), 0, "IORootParent", "IORootParent", NULL);
	io_add(IO_K(22), 0, IO_K(21), 0, "IOPowerConnection", "IOPowerConnection", NULL);
	{						/* the root domain below the connection in the IOPower plane */
		struct ior_node *rd = ior_by_key(IO_K(20));

		if (rd != NULL) rd->parent[1] = ior_by_key(IO_K(22))->id;
	}
	io_system_volumes(buf, 2048);
	free(buf, M_DARWIN_IPC);
	io_net_sync();
}

/* a record of ioregd (sysctl kern.darwinator.ioreg): the lock is held */
static int
io_record(const struct ior_record *r, const uint8_t *props)
{
	static uint64_t mine[IOR_MAXNODES];
	static int nmine;
	uint64_t par[IOR_NPLANES];
	struct ior_node *n;
	uint8_t *p;
	size_t plen = r->plen;
	bool isnew;
	int i;

	io_init();
	if (r->magic != IOR_MAGIC || (r->key & IO_KEY_KERNEL) != 0 || (r->key != 0 && r->key < IOR_KEY_PUBLISHER))
		return (EINVAL);
	switch (r->op) {
	case IOR_OP_RESET:
		for (i = 0; i < nmine; i++)
			io_terminate(mine[i]);
		nmine = 0;
		return (0);
	case IOR_OP_TERMINATE:
		io_terminate(r->key);
		for (i = 0; i < nmine; i++)
			if (mine[i] == r->key) mine[i--] = mine[--nmine];
		return (0);
	case IOR_OP_MESSAGE:
		if (r->key == 0)
			return (0);
		if ((n = ior_by_key(r->key)) == NULL)
			return (ENOENT);
		io_interest(n->id, (uint32_t)r->rdev, 0);
		return (0);
	case IOR_OP_PUBLISH:
		break;
	default:
		return (EINVAL);
	}
	if (r->key == 0)
		return (EINVAL);
	for (i = 0; i < IOR_NPLANES; i++)		/* 1, 2, 3 are the kernel's Root, platform and resources */
		par[i] = r->parent[i] != 0 && r->parent[i] < IOR_KEY_PUBLISHER ? IO_K(r->parent[i]) : r->parent[i];
	p = malloc(plen + 64, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	memcpy(p, props, plen);
	if (r->rdev != 0 && plen >= 8 && (rd32(p, 4) & 0x7f000000u) == IOS_DICT && (rd32(p, 4) & 0xffffff) > 0) {
		/* a medium: its device numbers as a Darwin program sees them in st_rdev, put in front of the dictionary */
		uint32_t dn = (uint32_t)darwin_from_dev((dev_t)r->rdev);
		uint8_t add[64];
		struct iob b;

		iob_init(&b, add, sizeof(add));
		iob_key(&b, "BSD Major"); iob_num(&b, dn >> 24, 32, false);
		iob_key(&b, "BSD Minor"); iob_num(&b, dn & 0xffffff, 32, false);
		memmove(p + 8 + b.n - 4, p + 8, plen - 8);
		memcpy(p + 8, add + 4, b.n - 4);
		plen += b.n - 4;
		wr32(p, 4, rd32(p, 4) + 2);
	}
	n = ior_put(r->key, par, r->name, r->cls, r->location, p, plen, &isnew);
	free(p, M_DARWIN_IPC);
	if (n == NULL)
		return (EINVAL);
	if (isnew) {
		if (nmine < IOR_MAXNODES) mine[nmine++] = r->key;
		io_published(n);
	}
	return (0);
}

static int
sysctl_darwin_ioreg(SYSCTL_HANDLER_ARGS)
{
	struct ior_record *r;
	uint8_t *buf;
	size_t len = req->newlen;
	int error;

	if (req->newptr == NULL)
		return (0);
	if (len < sizeof(*r) || len > sizeof(*r) + 65536)
		return (EINVAL);
	buf = malloc(len + 1, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	if ((error = SYSCTL_IN(req, buf, len)) == 0) {
		r = (struct ior_record *)buf;
		r->name[sizeof(r->name) - 1] = r->cls[sizeof(r->cls) - 1] = r->location[sizeof(r->location) - 1] = 0;
		if (r->plen != len - sizeof(*r))
			error = EINVAL;
		else {
			sx_xlock(&km_sx);
			error = io_record(r, buf + sizeof(*r));
			sx_xunlock(&km_sx);
		}
	}
	free(buf, M_DARWIN_IPC);
	return (error);
}
SYSCTL_DECL(_kern_darwinator);
SYSCTL_PROC(_kern_darwinator, OID_AUTO, ioreg, CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0, sysctl_darwin_ioreg, "", "I/O Kit registry: records of ioregd (ioreg.h)");

/* a reply with the one out parameter of the type io_name_t / io_string_t: the offset (0), the count and the bytes */
static void
io_reply_string(struct kmsg *m, int id, const char *str)
{
	uint8_t buf[8 + 520];
	uint32_t len = (uint32_t)strlen(str) + 1;

	memset(buf, 0, sizeof(buf));
	wr32(buf, 0, 0); wr32(buf, 4, len);
	memcpy(buf + 8, str, len);
	mig_reply_data(m, id, 0, buf, 8 + len);
}

static void
io_reply_null_port(struct kmsg *m, int id)
{
	struct kport *rp = m->reply.port;
	struct kmsg *r;
	uint8_t *rd;

	if (rp == NULL || rp->dead)
		return;
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = rd = malloc(40, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->size = 40;
	wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
	wr32(rd, 4, 40); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
	rd[28 + 10] = MM_MOVE_SEND_ONCE; rd[28 + 11] = 0;
	MQ_ENQ(&rp->q, r);
	rp->qn++; kq_post(rp);
	mq_wake(rp);
}

/* the reply of the _bin_buf routines (2888, 2889): the value goes into the buffer of the caller, the message has an out-of-line descriptor of no bytes and the length */
static void
io_reply_in_buffer(struct ktask *t, struct kmsg *m, int id, const uint8_t *val, size_t len, uint64_t ubuf)
{
	struct kmsg *r;
	uint8_t *rd;
	int error;

	error = t->p == curproc ? copyout(val, (void *)(uintptr_t)ubuf, len) : (proc_writemem(curthread, t->p, (vm_offset_t)ubuf, __DECONST(void *, val), len) == (ssize_t)len ? 0 : EFAULT);
	if (error != 0) { mig_reply(t, m, id, (int)0xe00002c2 /* kIOReturnBadArgument */, NULL, NULL, 0, NULL, 0); return; }
	if (m->reply.port == NULL || m->reply.port->dead) return;
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = rd = malloc(72, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->size = 64;
	wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
	wr32(rd, 4, 64); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
	r->ool[0].type = 1; r->ool[0].off = 28; r->ool[0].size = 0; r->ool[0].data = NULL; r->nool = 1;
	rd[28 + 11] = 1;				/* an out-of-line descriptor of no bytes: the value is in the buffer of the caller */
	wr32(rd, 52, 0);				/* the return code */
	{ uint64_t l64 = len; memcpy(rd + 56, &l64, 8); }	/* bufsize: the length of the value */
	TAILQ_INSERT_TAIL(&m->reply.port->q, r, link);
	m->reply.port->qn++; kq_post(m->reply.port);
	mq_wake(m->reply.port);
}

/* AppleKeyStore user client: io_connect_method as MIG packs it (selector, scalars, in-band input, out-of-line input, the sizes asked for the output); the work is applekeystore.c */
#define	AKS_MAXSC	16
typedef int uc_call_t(void *cookie, struct thread *td, struct darwinator_uc_args *);

static void
uc_marshal(struct thread *td, struct kmsg *m, int id, uc_call_t *call, void *cookie, bool unlock)
{
	uint8_t *d = m->data;
	uint32_t sel, nsc, off, incnt, nosc_max, outcap, i, inlen;
	uint64_t sc[AKS_MAXSC], osc[AKS_MAXSC], ool_in, ool_in_size, ool_out;
	uint32_t nosc = 0, outlen = 0;
	uint8_t *in = NULL, *out = NULL, *rep;
	size_t replen, inbandcnt;
	int kr;

	if (m->size < 44) { mig_reply(NULL, m, id, (int)0xe00002c2, NULL, NULL, 0, NULL, 0); return; }
	sel = rd32(d, 32); nsc = rd32(d, 36);
	if (nsc > AKS_MAXSC || 40 + (size_t)nsc * 8 + 4 > m->size) { mig_reply(NULL, m, id, (int)0xe00002c2, NULL, NULL, 0, NULL, 0); return; }
	for (i = 0; i < nsc; i++) memcpy(&sc[i], d + 40 + i * 8, 8);
	off = 40 + nsc * 8; incnt = rd32(d, off); off += 4;
	if (off + roundup2(incnt, 4) + 8 + 8 + 4 + 4 + 8 + 8 > m->size) { mig_reply(NULL, m, id, (int)0xe00002c2, NULL, NULL, 0, NULL, 0); return; }
	in = (uint8_t *)d + off; off += roundup2(incnt, 4);
	memcpy(&ool_in, d + off, 8); memcpy(&ool_in_size, d + off + 8, 8); off += 16;
	inbandcnt = rd32(d, off); nosc_max = rd32(d, off + 4); off += 8;
	memcpy(&ool_out, d + off, 8); memcpy(&outcap, d + off + 8, 4); (void)outcap; off += 16;
	{ uint64_t oos; memcpy(&oos, d + off - 8, 8); outcap = (uint32_t)oos; }
	if (nosc_max > AKS_MAXSC) nosc_max = AKS_MAXSC;
	inlen = incnt;
	if (ool_in_size != 0) {				/* the input struct is out of line: in the memory of the caller */
		if (ool_in_size > (1u << 20)) { mig_reply(NULL, m, id, (int)0xe00002c2, NULL, NULL, 0, NULL, 0); return; }
		in = malloc(ool_in_size, M_DARWIN_IPC, M_WAITOK | M_ZERO); inlen = (uint32_t)ool_in_size;
		if (copyin((void *)(uintptr_t)ool_in, in, inlen) != 0) { free(in, M_DARWIN_IPC); mig_reply(NULL, m, id, (int)0xe00002c1, NULL, NULL, 0, NULL, 0); return; }
	}
	nosc = nosc_max;
	{ size_t cap = ool_out != 0 ? outcap : inbandcnt; if (cap > (1u << 20)) cap = 1u << 20; out = malloc(cap + 8, M_DARWIN_IPC, M_WAITOK | M_ZERO); outlen = (uint32_t)cap; }
	{
		struct darwinator_uc_args a = { sel, sc, nsc, in, inlen, osc, nosc, out, outlen };

		if (unlock)
			sx_xunlock(&km_sx);
		kr = call(cookie, td, &a);
		if (unlock)
			sx_xlock(&km_sx);
		nosc = MIN(a.nscalars_out, nosc);
		outlen = MIN(a.outlen, outlen);
	}
	if (kr == 0 && ool_out != 0 && outlen > 0 && copyout(out, (void *)(uintptr_t)ool_out, outlen) != 0) kr = (int)0xe00002c1;
	if (kr != 0) { mig_reply(NULL, m, id, kr, NULL, NULL, 0, NULL, 0); goto done; }
	{	uint32_t inb = ool_out != 0 ? 0 : outlen;
		replen = 4 + roundup2(inb, 4) + 4 + (size_t)nosc * 8 + 8;
		rep = malloc(replen, M_DARWIN_IPC, M_WAITOK | M_ZERO);
		wr32(rep, 0, inb); if (inb) memcpy(rep + 4, out, inb);
		off = 4 + roundup2(inb, 4); wr32(rep, off, nosc); off += 4;
		for (i = 0; i < nosc; i++) { memcpy(rep + off, &osc[i], 8); off += 8; }
		{ uint64_t os = ool_out != 0 ? outlen : 0; memcpy(rep + off, &os, 8); }
		mig_reply_data(m, id, 0, rep, replen); free(rep, M_DARWIN_IPC); }
done:
	if (ool_in_size != 0) free(in, M_DARWIN_IPC);
	free(out, M_DARWIN_IPC);
}

static int
aks_call(void *cookie __unused, struct thread *td, struct darwinator_uc_args *a)
{
	return (darwin_aks_call(td, a->selector, __DECONST(uint64_t *, a->scalars), a->nscalars, __DECONST(uint8_t *, a->in),
	    a->inlen, a->scalars_out, &a->nscalars_out, a->out, &a->outlen));
}

/* IOSurfaceRoot user client: the request of io_connect_method as MIG packs it (iosurface.c does the work) */
static void
iosurf_method(struct thread *td, struct kmsg *m, int id)
{
	uint8_t *d = m->data;
	uint32_t sel = m->size >= 36 ? rd32(d, 32) : 0xffffffffu, nin = m->size >= 40 ? rd32(d, 36) : 0;

	if (darwin_debug >= 1)
		printf("darwinator: %s[%d]: IOSurfaceRoot method %u (%u scalars, %u bytes)\n", td->td_proc->p_comm, td->td_proc->p_pid, sel, nin, m->size);
	if (sel == IOSURF_SEL_LIMITS) {
		uint8_t out[4 + IOSURF_LIMITS_SIZE + 4 + 8];

		memset(out, 0, sizeof(out));
		wr32(out, 0, IOSURF_LIMITS_SIZE);			/* inband_outputCnt, inband_output; then scalar_outputCnt = 0 and ool_output_size = 0 */
		iosurface_limits(out + 4);
		mig_reply_data(m, id, 0, out, sizeof(out));
		return;
	}
	if (sel == IOSURF_SEL_CREATE && nin == 1 && m->size >= 56) {
		size_t off = 40 + (size_t)nin * 8;
		uint32_t incnt = rd32(d, off);
		uint8_t *out;
		int kr;

		if (off + 4 + incnt > m->size) { mig_reply(NULL, m, id, (int)0xe00002c2 /* kIOReturnBadArgument */, NULL, NULL, 0, NULL, 0); return; }
		out = malloc(4 + IOSURF_CREATE_SIZE + 4 + 8, M_DARWIN_IPC, M_WAITOK | M_ZERO);
		wr32(out, 0, IOSURF_CREATE_SIZE);
		kr = iosurface_create(td, d + off + 4, incnt, out + 4);
		if (kr == 0)
			mig_reply_data(m, id, 0, out, 4 + IOSURF_CREATE_SIZE + 4 + 8);
		else
			mig_reply(NULL, m, id, kr, NULL, NULL, 0, NULL, 0);
		free(out, M_DARWIN_IPC);
		return;
	}
	if (sel == IOSURF_SEL_LOOKUP && nin == 1 && m->size >= 48) {
		uint8_t *out = malloc(4 + IOSURF_CREATE_SIZE + 4 + 8, M_DARWIN_IPC, M_WAITOK | M_ZERO);
		uint64_t sid;
		int kr;

		memcpy(&sid, d + 40, 8);
		wr32(out, 0, IOSURF_CREATE_SIZE);
		kr = iosurface_lookup(td, sid, out + 4);
		if (kr == 0)
			mig_reply_data(m, id, 0, out, 4 + IOSURF_CREATE_SIZE + 4 + 8);
		else
			mig_reply(NULL, m, id, kr, NULL, NULL, 0, NULL, 0);
		free(out, M_DARWIN_IPC);
		return;
	}
	if (sel == IOSURF_SEL_CREATE_PORT && nin == 2 && m->size >= 56) {	/* IOSurfaceCreateMachPort: a new port of the surface, its send right named in the caller; the name comes back as the one scalar output */
		struct ktask *t = kt_task(td->td_proc);
		struct kport *p;
		struct kent *e = NULL;
		uint64_t sid, name;
		uint8_t out[4 + 4 + 8 + 8];
		int kr;

		memcpy(&sid, d + 40, 8);
		if (t == NULL || (kr = iosurface_port_ref(td, (uint32_t)sid)) != 0) { mig_reply(NULL, m, id, t == NULL ? KERN_FAILURE : kr, NULL, NULL, 0, NULL, 0); return; }
		p = kp_new(KP_IOSURF);
		p->kpid = (pid_t)sid;
		e = ent_add(t, p, MM_MAKE_SEND);
		p->refs--;
		if (e == NULL) { kp_unref(p); mig_reply(NULL, m, id, (int)0xe00002bd /* kIOReturnNoResources */, NULL, NULL, 0, NULL, 0); return; }
		name = e->name;
		memset(out, 0, sizeof(out));
		wr32(out, 4, 1);					/* inband_outputCnt 0, scalar_outputCnt 1, the scalar, ool_output_size 0 */
		memcpy(out + 8, &name, 8);
		if (darwin_debug >= 1)
			printf("darwinator: %s[%d]: IOSurface %u: port %#x\n", td->td_proc->p_comm, td->td_proc->p_pid, (uint32_t)sid, (uint32_t)name);
		mig_reply_data(m, id, 0, out, sizeof(out));
		return;
	}
	if (sel == IOSURF_SEL_LOOKUP_PORT && nin == 1 && m->size >= 48) {	/* IOSurfaceLookupFromMachPort: the surface that a port of the caller names */
		struct ktask *t = kt_task(td->td_proc);
		struct kent *e;
		uint64_t pname;
		uint32_t sid = 0;
		uint8_t *out;
		int kr;

		memcpy(&pname, d + 40, 8);
		if (t != NULL && (e = ent_by_name(t, (uint32_t)pname)) != NULL && e->port->kind == KP_IOSURF)
			sid = (uint32_t)e->port->kpid;
		if (sid == 0) { mig_reply(NULL, m, id, (int)0xe00002c2 /* kIOReturnBadArgument */, NULL, NULL, 0, NULL, 0); return; }
		out = malloc(4 + IOSURF_CREATE_SIZE + 4 + 8, M_DARWIN_IPC, M_WAITOK | M_ZERO);
		wr32(out, 0, IOSURF_CREATE_SIZE);
		kr = iosurface_lookup_port(td, sid, out + 4);
		if (kr == 0)
			mig_reply_data(m, id, 0, out, 4 + IOSURF_CREATE_SIZE + 4 + 8);
		else
			mig_reply(NULL, m, id, kr, NULL, NULL, 0, NULL, 0);
		free(out, M_DARWIN_IPC);
		return;
	}
	mig_reply(NULL, m, id, sel < 64 ? (int)0xe00002c7 /* kIOReturnUnsupported */ : (int)0xe00002c2 /* kIOReturnBadArgument: past the last method */, NULL, NULL, 0, NULL, 0);
}

/* an io_name_t / io_string_t argument at `at' (offset, count, characters): copied out; returns the place after it */
static uint32_t
io_req_name(struct kmsg *m, uint32_t at, char *out, size_t outsz)
{
	uint32_t cnt;

	out[0] = 0;
	if (at + 8 > m->size)
		return (m->size);
	cnt = rd32(m->data, at + 4);
	if (cnt > m->size - at - 8)
		return (m->size);
	strlcpy(out, (const char *)m->data + at + 8, MIN(outsz, (size_t)cnt + 1));
	return (at + 8 + roundup2(cnt, 4));
}

/* the matching dictionary of a request: inline bytes (the _bin routines: count, bytes) or XML (a string: offset, count, characters) */
static struct iotree *
io_req_matching(struct kmsg *m, uint32_t at, bool binary, uint32_t *after)
{
	uint32_t cnt;

	if (!binary)
		at += 4;
	if (at + 4 > m->size)
		return (NULL);
	cnt = rd32(m->data, at); at += 4;
	if (cnt == 0 || cnt > m->size - at)
		return (NULL);
	if (after != NULL)
		*after = at + roundup2(cnt, 4);
	if (binary)
		return (ior_parse(m->data + at, cnt));
	{
		char *x = malloc(cnt + 1, M_DARWIN_IPC, M_WAITOK | M_ZERO);
		struct iotree *t;

		memcpy(x, m->data + at, cnt);
		t = ior_parse_xml(x, cnt);
		free(x, M_DARWIN_IPC);
		return (t);
	}
}

/* the async reference of a notification request (io_async_ref64_t: the count of words, the words): the callback and its context that libIOKit wants back */
static void
io_req_ref(struct kmsg *m, uint32_t at, uint64_t ref[8])
{
	uint32_t cnt;

	if (at + 4 > m->size)
		return;
	cnt = rd32(m->data, at);
	if (cnt <= 8 && (size_t)cnt * 8 <= m->size - at - 4)
		memcpy(ref, m->data + at + 4, (size_t)cnt * 8);
}

static void
io_matches(struct ioobj *o, const struct iov *d)
{
	struct ior_node *n;
	int cursor = 0;
	uint64_t last = 0;

	for (;;) {					/* in the order of the ids */
		struct ior_node *best = NULL;

		cursor = 0;
		while ((n = ior_next(&cursor)) != NULL)
			if (n->id > last && (best == NULL || n->id < best->id))
				best = n;
		if (best == NULL)
			return;
		last = best->id;
		if (ior_match(best, d))
			io_obj_add(o, best->id);
	}
}

static void
io_reply_port(struct ktask *t, struct kmsg *m, int id, struct kport *np)
{
	mig_reply(t, m, id, 0, np, NULL, 0, NULL, 0);
	kp_unref(np);
}

static void
io_reply_u32(struct kmsg *m, int id, uint32_t v)
{
	mig_reply_data(m, id, 0, &v, 4);
}

/* a property of a node, or (kIORegistryIterateRecursively 1) of the entries below it, (with kIORegistryIterateParents 2) of those above it, in the plane */
static const struct iov *
io_search(struct ior_node *n, int plane, const char *key, uint32_t opts)
{
	const struct iov *v = ior_dict_get(ior_tree_root(n->tree), key);
	uint64_t kids[64], id;
	int i, nk, depth;

	if (v != NULL || (opts & 1) == 0 || plane < 0)
		return (v);
	if (opts & 2) {
		for (depth = 0, id = n->parent[plane]; id != 0 && depth < 32 && v == NULL; depth++) {
			struct ior_node *p = ior_by_id(id);

			if (p == NULL) break;
			v = ior_dict_get(ior_tree_root(p->tree), key);
			id = p->parent[plane];
		}
		return (v);
	}
	nk = ior_children(n->id, plane, kids, 64);
	for (i = 0; i < nk && v == NULL; i++)
		v = io_search(ior_by_id(kids[i]), plane, key, opts);
	return (v);
}

/* a serialized value into the buffer of the caller, or out of line when it does not fit (as xnu does) */
static void
io_reply_value(struct ktask *t, struct kmsg *m, int id, const uint8_t *val, size_t len, uint64_t ubuf, uint64_t usize)
{
	struct kmsg *r;
	uint8_t *rd;

	if (len <= usize && ubuf != 0) {
		io_reply_in_buffer(t, m, id, val, len, ubuf);
		return;
	}
	if (m->reply.port == NULL || m->reply.port->dead)
		return;
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = rd = malloc(64, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->size = 64;
	wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
	wr32(rd, 4, 64); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
	r->ool[0].type = 1; r->ool[0].off = 28; r->ool[0].size = (uint32_t)len;
	r->ool[0].data = malloc(len, M_DARWIN_IPC, M_WAITOK); memcpy(r->ool[0].data, val, len);
	r->nool = 1;
	rd[28 + 11] = 1;
	wr32(rd, 40, (uint32_t)len);
	MQ_ENQ(&m->reply.port->q, r);
	m->reply.port->qn++; kq_post(m->reply.port);
	mq_wake(m->reply.port);
}

/* io_registry_entry_get_path_ool: the path in line, an empty out of line part */
static void
io_reply_path_ool(struct kmsg *m, int id, const char *path)
{
	uint32_t len = (uint32_t)strlen(path) + 1;
	size_t size = 64 + roundup2(len, 4) + 4;
	struct kmsg *r;
	uint8_t *rd;

	if (m->reply.port == NULL || m->reply.port->dead)
		return;
	r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->data = rd = malloc(size, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	r->size = size;
	wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
	wr32(rd, 4, size); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
	r->ool[0].type = 1; r->ool[0].off = 28; r->nool = 1;
	rd[28 + 11] = 1;
	wr32(rd, 60, len);
	memcpy(rd + 64, path, len);
	MQ_ENQ(&m->reply.port->q, r);
	m->reply.port->qn++; kq_post(m->reply.port);
	mq_wake(m->reply.port);
}

static void
io_walk_push(struct ioobj *o, uint64_t id)
{
	struct io_frame *f;

	if (o->depth >= IO_DEPTH)
		return;
	f = &o->frame[o->depth++];
	f->ids = malloc(256 * sizeof(*f->ids), M_DARWIN_IPC, M_WAITOK);
	f->n = ior_children(id, o->plane, f->ids, 256);
	f->pos = 0;
}

/* the next entry of an iterator; 0 at the end */
static uint64_t
io_iter_next(struct ioobj *o)
{
	if (o->type == IO_WALK) {
		if ((o->opts & 1) != 0 && o->cur != 0)		/* kIORegistryIterateRecursively: into the one given last */
			io_walk_push(o, o->cur);
		o->cur = 0;
		while (o->depth > 0) {
			struct io_frame *f = &o->frame[o->depth - 1];

			if (f->pos < f->n)
				return (o->cur = f->ids[f->pos++]);
			if ((o->opts & 1) == 0 || o->depth == 1)
				break;
			free(f->ids, M_DARWIN_IPC);
			o->depth--;
		}
		return (0);
	}
	while (o->pos < o->n) {
		uint64_t id = o->ids[o->pos++];

		if (ior_by_id(id) != NULL)
			return (id);
	}
	o->armed = true;				/* a notification: the next arrival wakes (IOServiceUserNotification::copyNextObject) */
	return (0);
}

/*
 * The user clients: which services open one, and what a connection answers to a call that it has no method for.  The
 * values are those of macOS 26.7.2 (tests/mac/iokit_uc.c), that is IOUserClient's defaults (xnu iokit/Kernel/IOUserClient.cpp)
 * with each driver's own choices.  A class that is not here has no user client: IOServiceOpen fails and gives no
 * connection, so a program takes its way without the device instead of using zeros.  A new driver adds its row and,
 * for its methods, a branch in the io_connect_method case.
 */
#define	IOK_BADARG	((int)0xe00002c2)	/* kIOReturnBadArgument */
#define	IOK_UNSUPPORTED	((int)0xe00002c7)	/* kIOReturnUnsupported */
#define	IOK_NORESOURCES	((int)0xe00002be)	/* kIOReturnNoResources */
static const struct io_ucrow {
	const char	*cls;
	uint32_t	type, ntype;		/* the connection types that open: type .. type + ntype - 1 */
	int		method;			/* a method that the client does not have */
	int		port;			/* io_connect_set_notification_port */
	const char	*entitlement;		/* without it the open answers kIOReturnNoMemory (initWithTask of IOHIDFamily's clients) */
} io_uc[] = {
	{ "IOPMrootDomain",	0, UINT32_MAX,	IOK_BADARG,		0 },
	{ "IOSurfaceRoot",	0, 1,		IOK_BADARG,		IOK_UNSUPPORTED },
	{ "AppleKeyStore",	0, UINT32_MAX,	IOK_BADARG,		0 },
	{ "IOHIDSystem",	0, 1,		IOK_UNSUPPORTED,	0,	/* type 0, the server's client (WindowServer's), takes an event queue's port */
	    "com.apple.hid.system.server-access" },
	{ "IOHIDSystem",	1, 1,		IOK_UNSUPPORTED,	IOK_UNSUPPORTED },	/* type 1, the parameter client */
	{ "IOHIDSystem",	3, 1,		IOK_UNSUPPORTED,	IOK_UNSUPPORTED,	/* type 3, the event system's client */
	    "com.apple.hid.system.user-access-service" },
};

/* the row of the registered driver's class (darwinator_uc.h): its open decides the types */
static const struct io_ucrow io_prov_row = { NULL, 0, UINT32_MAX, IOK_BADARG, 0 };

/* The row of a service class and connection type; NULL: no user client, *err is what IOServiceOpen answers. */
static const struct io_ucrow *
io_uc_row(const char *cls, uint32_t type, int *err)
{
	u_int i;

	if (io_prov != NULL && strcmp(cls, io_prov->cls) == 0)
		return (&io_prov_row);
	for (i = 0; i < nitems(io_uc); i++)
		if (strcmp(cls, io_uc[i].cls) == 0 && type >= io_uc[i].type && type - io_uc[i].type < io_uc[i].ntype)
			return (&io_uc[i]);
	if (err != NULL)
		*err = strcmp(cls, "IOPlatformExpertDevice") == 0 || strcmp(cls, "IONetworkStack") == 0 ? IOK_BADARG :
		    strcmp(cls, "IOBlockStorageDevice") == 0 ? IOK_NORESOURCES : IOK_UNSUPPORTED;
	return (NULL);
}


/* io_connect_method unpacked for iokit_methods.c: selector (32), scalar_inputCnt (36), the scalars, inband_inputCnt and the bytes, ool_input and size,
 * inband_outputCnt, scalar_outputCnt (the room), ool_output and size; the answer: inband bytes (none here), the scalars, ool_output_size */
static void
iom_serve(struct thread *td, struct kmsg *m, int id, int (*method)(struct thread *, struct iom *))
{
	struct iom a;
	uint8_t *d = m->data, out[4 + 4 + IOM_SCALARS * 8 + 8];
	size_t at = 40, len;
	int kr;

	memset(&a, 0, sizeof(a));
	if (m->size < 44 || (a.nin = rd32(d, 36)) > IOM_SCALARS || m->size < at + 8 * (size_t)a.nin + 4)
		goto bad;
	a.sel = rd32(d, 32);
	memcpy(a.in, d + at, 8 * (size_t)a.nin);
	at += 8 * (size_t)a.nin;
	a.ninbytes = rd32(d, at);
	at += 4;
	if (a.ninbytes > 4096 || m->size < at + roundup2(a.ninbytes, 4) + 16 + 8 + 16)
		goto bad;
	a.inbytes = d + at;
	at += roundup2(a.ninbytes, 4) + 16;		/* the out of line input: none of these methods takes a large structure */
	a.maxoutbytes = rd32(d, at);
	a.maxout = MIN(rd32(d, at + 4), IOM_SCALARS);
	kr = method(td, &a);
	if (darwin_debug >= 1)
		printf("darwinator: %s[%d]: IOKit method %u (%u scalars, %u bytes): %#x\n", td->td_proc->p_comm, td->td_proc->p_pid, a.sel, a.nin, a.ninbytes, kr);
	if (kr != 0) {
		mig_reply(NULL, m, id, kr, NULL, NULL, 0, NULL, 0);
		return;
	}
	memset(out, 0, sizeof(out));
	wr32(out, 4, a.nout);
	memcpy(out + 8, a.out, 8 * (size_t)a.nout);
	len = 8 + 8 * (size_t)a.nout + 8;
	mig_reply_data(m, id, 0, out, len);
	return;
bad:
	mig_reply(NULL, m, id, (int)0xe00002c2 /* kIOReturnBadArgument */, NULL, NULL, 0, NULL, 0);
}

static void
io_serve(struct ktask *t, struct kport *dest, struct kmsg *m, int id)
{
	struct ioobj *o = dest->kind == KP_IOOBJ ? dest->io : NULL;
	struct ior_node *node = NULL;
	struct kport *np;
	char plane_name[32], str[512], path[512];
	uint64_t kids[256];
	uint32_t at;
	int plane, i, n;

	io_init();
	if (o != NULL && (o->type == IO_ENTRY || o->type == IO_CONN))
		node = ior_by_id(o->node);
	switch (id) {
	case 2877: {					/* io_server_version(master, *version): the version of the IOKit server (the one of macOS 12: 20190423) */
		uint64_t v = 20190423;

		mig_reply_data(m, id, 0, &v, 8);
		return;
	}
	case 2827:					/* io_registry_get_root_entry(master, *root) */
		io_reply_port(t, m, id, io_new_obj(IO_ENTRY, IOR_ROOT_ID));
		return;
	case 2809:					/* io_registry_entry_from_path(master, path, *entry) */
		(void)io_req_name(m, 32, str, sizeof(str));
		node = ior_from_path(str);
		if (node == NULL) { io_reply_null_port(m, id); return; }
		io_reply_port(t, m, id, io_new_obj(IO_ENTRY, node->id));
		return;
	case 2806: case 2833: {				/* io_registry_create_iterator(master, plane, options) / io_registry_entry_create_iterator(entry, plane, options) */
		if (id == 2833 && node == NULL) break;
		at = io_req_name(m, 32, plane_name, sizeof(plane_name));
		if ((plane = ior_plane(plane_name)) < 0 || at + 4 > m->size) break;
		np = io_new_obj(IO_WALK, 0);
		((struct ioobj *)np->io)->plane = plane;
		((struct ioobj *)np->io)->opts = rd32(m->data, at);
		if (rd32(m->data, at) & 2) {		/* kIORegistryIterateParents */
			struct ioobj *w = np->io;
			uint64_t p = node != NULL ? node->parent[plane] : 0;

			w->type = IO_ITER;
			while (p != 0 && w->n < 32) {
				struct ior_node *pn = ior_by_id(p);

				io_obj_add(w, p);
				p = (w->opts & 1) && pn != NULL ? pn->parent[plane] : 0;
			}
		} else
			io_walk_push(np->io, node != NULL ? node->id : IOR_ROOT_ID);
		io_reply_port(t, m, id, np);
		return;
	}
	case 2807:					/* io_registry_iterator_enter_entry */
		if (o == NULL || o->type != IO_WALK) break;
		if (o->cur != 0) { io_walk_push(o, o->cur); o->cur = 0; }
		mig_reply_data(m, id, 0, NULL, 0);
		return;
	case 2808:					/* io_registry_iterator_exit_entry */
		if (o == NULL || o->type != IO_WALK) break;
		if (o->depth <= 1) { mig_reply_data(m, id, (int)0xe00002f0 /* kIOReturnNoDevice */, NULL, 0); return; }
		free(o->frame[--o->depth].ids, M_DARWIN_IPC);
		o->cur = 0;
		mig_reply_data(m, id, 0, NULL, 0);
		return;
	case 2888: case 2878: {				/* io_registry_entry_get_properties_bin_buf(entry, buf, *bufsize, *properties) */
		if (node == NULL || id == 2878 || m->size < 48) break;
		io_reply_value(t, m, id, node->props, node->plen, rd64(m->data, 32), rd64(m->data, 40));
		return;
	}
	case 2889: {					/* io_registry_entry_get_property_bin_buf(entry, plane, name, options, buf, *bufsize, *properties) */
		const struct iov *v;
		uint32_t opts;
		uint8_t *val;
		size_t len;

		if (node == NULL || m->size < 56) break;
		at = io_req_name(m, 32, plane_name, sizeof(plane_name));
		at = io_req_name(m, at, str, sizeof(str));
		if (at + 20 > m->size) break;
		opts = rd32(m->data, at); at += 4;
		v = io_search(node, ior_plane(plane_name), str, opts);
		if (darwin_debug >= 1)
			printf("darwinator: IOKit: property \"%s\" of %s: %s\n", str, node->name, v != NULL ? "known" : "not found");
		if (v == NULL) { mig_reply(t, m, id, (int)0xe00002f0 /* kIOReturnNotFound */, NULL, NULL, 0, NULL, 0); return; }
		len = 4 + (size_t)(v->end - v->start);
		val = malloc(len, M_DARWIN_IPC, M_WAITOK);
		wr32(val, 0, IOS_SIGNATURE);
		memcpy(val + 4, v->start, len - 4);
		wr32(val, 4, rd32(val, 4) | IOS_END);
		io_reply_value(t, m, id, val, len, rd64(m->data, at), rd64(m->data, at + 8));
		free(val, M_DARWIN_IPC);
		return;
	}
	case 2832: case 2890:				/* io_service_wait_quiet: nothing is busy */
		mig_reply_data(m, id, 0, NULL, 0);
		return;
	case 2831:					/* io_service_get_busy_state */
		io_reply_u32(m, id, 0);
		return;
	case 2804: case 2873: case 2880: case 2881: {	/* io_service_get_matching_services / _service (XML) and the _bin forms */
		struct iotree *match = io_req_matching(m, 32, id >= 2880, NULL);

		np = io_new_obj(IO_ITER, 0);
		if (match != NULL)
			io_matches(np->io, ior_tree_root(match));
		ior_tree_free(match);
		n = ((struct ioobj *)np->io)->n;
		if (darwin_debug >= 1)
			printf("darwinator: IOKit: matching: %d node(s)\n", n);
		if (id == 2873 || id == 2880) {		/* a single service: the first, or none */
			uint64_t first = n > 0 ? ((struct ioobj *)np->io)->ids[0] : 0;

			kp_unref(np);
			if (first == 0) { io_reply_null_port(m, id); return; }
			np = io_new_obj(IO_ENTRY, first);
		}
		io_reply_port(t, m, id, np);
		return;
	}
	case 2844: case 2882: {				/* io_service_match_property_table(service, matching, *matches) */
		struct iotree *match;

		if (node == NULL) break;
		match = io_req_matching(m, 32, id == 2882, NULL);
		io_reply_u32(m, id, match != NULL && ior_match(node, ior_tree_root(match)));
		ior_tree_free(match);
		return;
	}
	case 2884: {					/* io_service_add_notification_bin(master, type, matching, wake port, reference, *notification) */
		struct ioobj *w;

		if (m->size < 64 || m->ncarry < 1) break;
		at = io_req_name(m, 48, str, sizeof(str));
		np = io_new_obj(IO_NOTE, 0);
		w = np->io;
		LIST_INSERT_HEAD(&io_watchers, w, link);
		w->ntype = strcmp(str, "IOServiceTerminate") == 0 ? 102 : strstr(str, "Publish") != NULL ? 100 : 101;
		w->match = io_req_matching(m, at, true, &at);
		io_req_ref(m, at, w->ref);
		w->wake = m->carry[0].port; w->wake->refs++;
		if (w->ntype != 102 && w->match != NULL)
			io_matches(w, ior_tree_root(w->match));
		if (darwin_debug >= 1)
			printf("darwinator: IOKit: notification %s: %d node(s) now\n", str, w->n);
		io_reply_port(t, m, id, np);
		return;
	}
	case 2869: {					/* io_service_add_interest_notification(service, type, wake port, reference, *notification) */
		struct ioobj *w;

		if (node == NULL || m->size < 64 || m->ncarry < 1) break;
		at = io_req_name(m, 48, str, sizeof(str));
		np = io_new_obj(IO_INTEREST, node->id);
		w = np->io;
		LIST_INSERT_HEAD(&io_watchers, w, link);
		w->general = strcmp(str, "IOGeneralInterest") == 0;
		if (strcmp(node->cls, "IOPMrootDomain") == 0 && (strcmp(str, "IOAppPowerStateInterest") == 0 || strcmp(str, "IOPriorityPowerStateInterest") == 0))
			w->power_ref = ++io_power_seq;
		io_req_ref(m, at, w->ref);
		w->wake = m->carry[0].port; w->wake->refs++;
		io_reply_port(t, m, id, np);
		return;
	}
	case 2871:					/* io_registry_entry_get_registry_entry_id: Metal asks it of its accelerator for MTLDevice.registryID */
		if (node == NULL) break;
		mig_reply_data(m, id, 0, &node->id, 8);
		return;
	case 2802: {					/* io_iterator_next(iterator, *object) */
		uint64_t next;

		if (o == NULL || (o->type != IO_ITER && o->type != IO_WALK && o->type != IO_NOTE)) break;
		if ((next = io_iter_next(o)) == 0) { io_reply_null_port(m, id); return; }
		io_reply_port(t, m, id, io_new_obj(IO_ENTRY, next));
		return;
	}
	case 2803:					/* io_iterator_reset */
		if (o != NULL && o->type == IO_ITER)
			o->pos = 0;
		else if (o != NULL && o->type == IO_WALK && o->depth > 0) {
			while (o->depth > 1) free(o->frame[--o->depth].ids, M_DARWIN_IPC);
			o->frame[0].pos = 0;
			o->cur = 0;
		}
		mig_reply_data(m, id, 0, NULL, 0);
		return;
	case 2834:					/* io_iterator_is_valid */
		io_reply_u32(m, id, 1);
		return;
	case 2810: case 2800:				/* io_registry_entry_get_name / io_object_get_class */
		if (node == NULL) break;
		io_reply_string(m, id, id == 2810 ? node->name : node->cls);
		return;
	case 2843: case 2854:				/* io_registry_entry_get_name_in_plane / _location_in_plane(entry, plane) */
		if (node == NULL) break;
		(void)io_req_name(m, 32, plane_name, sizeof(plane_name));
		if (!ior_in_plane(node, ior_plane(plane_name)) || (id == 2854 && node->location[0] == 0)) {
			mig_reply(t, m, id, (int)0xe00002f0 /* kIOReturnNotFound */, NULL, NULL, 0, NULL, 0);
			return;
		}
		io_reply_string(m, id, id == 2843 ? node->name : node->location);
		return;
	case 2826: case 2885:				/* io_registry_entry_get_path(entry, plane) / _ool */
		if (node == NULL) break;
		(void)io_req_name(m, 32, plane_name, sizeof(plane_name));
		if (ior_path(node, ior_plane(plane_name), path, sizeof(path)) == 0) {
			mig_reply(t, m, id, (int)0xe00002f0 /* kIOReturnNotFound */, NULL, NULL, 0, NULL, 0);
			return;
		}
		if (id == 2826) io_reply_string(m, id, path); else io_reply_path_ool(m, id, path);
		return;
	case 2829:					/* io_registry_entry_in_plane */
		if (node == NULL) break;
		(void)io_req_name(m, 32, plane_name, sizeof(plane_name));
		io_reply_u32(m, id, ior_in_plane(node, ior_plane(plane_name)));
		return;
	case 2813: case 2814:				/* io_registry_entry_get_child_iterator / _parent_iterator(entry, plane) */
		if (node == NULL) break;
		(void)io_req_name(m, 32, plane_name, sizeof(plane_name));
		if ((plane = ior_plane(plane_name)) < 0) break;
		np = io_new_obj(IO_ITER, 0);
		if (id == 2813) {
			n = ior_children(node->id, plane, kids, 256);
			for (i = 0; i < n; i++) io_obj_add(np->io, kids[i]);
		} else if (node->parent[plane] != 0)
			io_obj_add(np->io, node->parent[plane]);
		io_reply_port(t, m, id, np);
		return;
	case 2801:					/* io_object_conforms_to(object, class) */
		if (node == NULL) { io_reply_u32(m, id, 0); return; }
		(void)io_req_name(m, 32, str, sizeof(str));
		io_reply_u32(m, id, ior_conforms(node->cls, str));
		return;
	case 2860: {					/* io_object_get_superclass(master, class, *superclass) */
		const char *s;

		(void)io_req_name(m, 32, str, sizeof(str));
		if ((s = ior_superclass(str)) == NULL) { mig_reply(t, m, id, (int)0xe00002f0, NULL, NULL, 0, NULL, 0); return; }
		io_reply_string(m, id, s);
		return;
	}
	case 2817:					/* io_connect_get_service */
		if (o == NULL || o->type != IO_CONN) break;
		io_reply_port(t, m, id, io_new_obj(IO_ENTRY, o->node));
		return;
	case 2828: case 2821:				/* io_registry_entry_set_properties / io_connect_set_properties: taken, nothing is kept */
		io_reply_u32(m, id, 0);
		return;
	case 2856: {					/* io_service_get_state: registered, matched, active; not busy */
		uint8_t st[20];

		memset(st, 0, sizeof(st));
		st[0] = 6;			/* kIOServiceRegisteredState | kIOServiceMatchedState (1 would be inactive) */
		mig_reply_data(m, id, 0, st, sizeof(st));
		return;
	}
	case 2862: {					/* io_service_open_extended(service, task, connect_type, ndr, properties, out result, out connection) */
		const struct io_ucrow *uc;
		struct kmsg *r;
		uint8_t *rd;
		uint32_t type;
		int err = 0;

		if (node == NULL || m->reply.port == NULL || m->reply.port->dead) break;
		/* the request: header, descriptor count, the task (12 bytes at 28) and the properties (ool, 16 bytes), NDR, connect_type */
		type = m->size >= 68 ? rd32(m->data, 64) : 0;
		uc = io_uc_row(node->cls, type, &err);
		if (uc != NULL && uc->entitlement != NULL && !darwin_has_entitlement(curthread, uc->entitlement)) {
			uc = NULL;
			err = (int)0xe00002bd /* kIOReturnNoMemory */;
		}
		np = NULL;
		if (uc == &io_prov_row) {			/* a driver's client: it says which types open */
			const struct darwinator_uc_provider *p = io_prov;
			void *cookie = NULL;

			if ((err = p->open(curthread, type, &cookie)) == 0) {
				np = io_new_obj(IO_CONN, node->id);
				((struct ioobj *)np->io)->prov = p;
				((struct ioobj *)np->io)->cookie = cookie;
				((struct ioobj *)np->io)->opts = type;
				atomic_add_int(&io_prov_open, 1);
			}
		} else if (uc != NULL) {
			np = io_new_obj(IO_CONN, node->id);
			((struct ioobj *)np->io)->opts = type;
		}
		r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
		r->data = rd = malloc(52, M_DARWIN_IPC, M_WAITOK | M_ZERO);
		r->size = 52;
		wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
		wr32(rd, 4, 52); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
		if (np != NULL) {
			r->carry[0].port = np; np->refs++; r->carry[0].disp = MM_MOVE_SEND; r->carry[0].nameoff = 28;
			r->ncarry = 1;
		}
		rd[28 + 10] = MM_MOVE_SEND; rd[28 + 11] = 0;
		wr32(rd, 48, (uint32_t)err);			/* *result; the connection is MACH_PORT_NULL when it is not success */
		MQ_ENQ(&m->reply.port->q, r);
		m->reply.port->qn++; kq_post(m->reply.port);
		mq_wake(m->reply.port);
		kp_unref(np);
		if (darwin_debug >= 1)
			printf("darwinator: IOKit: open of %s type %u: %#x\n", node->name, type, err);
		return;
	}
	case 2865:					/* io_connect_method */
	case 2866: {					/* io_connect_async_method: no asynchronous method is implemented */
		const struct io_ucrow *uc;
		uint32_t sel;

		if (o == NULL || o->type != IO_CONN || node == NULL) break;
		if (id == 2865 && o->prov != NULL) {
			const struct darwinator_uc_provider *prov = o->prov;
			void *cookie = o->cookie;

			/* a driver's method may sleep (a completion wait): not under the lock of all Mach IPC.  The request holds its ports. */
			uc_marshal(curthread, m, id, prov->method, cookie, true);
			return;
		}
		if ((uc = io_uc_row(node->cls, o->opts, NULL)) == NULL) break;
		if (id == 2865 && strcmp(node->cls, "IOSurfaceRoot") == 0) {
			iosurf_method(curthread, m, id);
			return;
		}
		if (id == 2865 && strcmp(node->cls, "AppleKeyStore") == 0) {
			uc_marshal(curthread, m, id, aks_call, NULL, false);
			return;
		}
		if (id == 2865 && strcmp(node->cls, "IOPMrootDomain") == 0) {
			iom_serve(curthread, m, id, darwin_rootdomain_method);
			return;
		}
		if (id == 2865 && strcmp(node->cls, "IOHIDSystem") == 0 && o->opts == 1) {
			iom_serve(curthread, m, id, darwin_hidparam_method);
			return;
		}
		{
			/* the async form has the wake port's descriptor in front, then NDR, referenceCnt (48) and the references */
			size_t at = id == 2865 ? 32 : m->size >= 52 && rd32(m->data, 48) <= 8 ? 52 + 8 * (size_t)rd32(m->data, 48) : m->size;

			sel = m->size >= at + 4 ? rd32(m->data, at) : 0;
		}
		if (darwin_debug >= 1)
			printf("darwinator: IOKit: method %u of the connection to %s: not implemented\n", sel, node->name);
		/* IOSurfaceRoot has asynchronous methods (the first 64 selectors here): unsupported, not a bad argument */
		mig_reply(t, m, id, id == 2866 && sel < 64 && strcmp(node->cls, "IOSurfaceRoot") == 0 ? IOK_UNSUPPORTED : uc->method, NULL, NULL, 0, NULL, 0);
		return;
	}
	case 2863:					/* io_connect_map_memory_into_task: no memory type here (IOUserClient::clientMemoryForType) */
		if (o == NULL || o->type != IO_CONN) break;
		mig_reply(t, m, id, IOK_BADARG, NULL, NULL, 0, NULL, 0);
		return;
	case 2867: {					/* io_connect_set_notification_port_64 */
		const struct io_ucrow *uc;

		if (o == NULL || o->type != IO_CONN || node == NULL || (uc = io_uc_row(node->cls, o->opts, NULL)) == NULL) break;
		mig_reply(t, m, id, uc->port, NULL, NULL, 0, NULL, 0);
		return;
	}
	case 2816:					/* io_service_close */
		mig_reply_data(m, id, 0, NULL, 0);
		return;
	case 2830:					/* io_object_get_retain_count */
		io_reply_u32(m, id, 1);
		return;
	default:
		break;
	}
	if (darwin_debug >= 1)
		printf("darwinator: IOKit request %d is not served (it fails)\n", id);
	mig_reply(t, m, id, (int)0xe00002c7 /* kIOReturnUnsupported */, NULL, NULL, 0, NULL, 0);
}


/* iokit_user_client_trap (mach trap 100): (connection, index, p1 .. p6): the fast methods of a user client.  IOSurfaceRoot: 2 lock (surface id, options, *seed), 3 unlock (surface id, options, *seed),
 * 5 release (surface id): found in IOSurface.framework (_IOSurfaceClientLock calls IOConnectTrap3(connection, 2, id, options, &seed)).  A surface is not locked against anybody here: the seed stays 0. */
static int
darwin_iokit_user_client_trap(struct thread *td, struct darwin_args *uap)
{
	struct ktask *t;
	struct kent *e;
	uint32_t idx = (uint32_t)uap->a[1];
	bool surf = false, conn = false;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) != NULL && (e = ent_by_name(t, (uint32_t)uap->a[0])) != NULL && e->port->kind == KP_IOOBJ && e->port->io != NULL &&
	    ((struct ioobj *)e->port->io)->type == IO_CONN) {
		struct ior_node *n = ior_by_id(((struct ioobj *)e->port->io)->node);

		conn = true;
		surf = n != NULL && strcmp(n->cls, "IOSurfaceRoot") == 0;
	}
	sx_xunlock(&km_sx);
	if (!conn)
		return (kr_ret(td, IOK_BADARG));
	if (!surf)				/* a client without this trap answers success (iokit_user_client_trap of xnu; macOS 26.7.2 too) */
		return (kr_ret(td, 0));
	return (kr_ret(td, iosurface_trap(td, idx, uap->a[2], uap->a[3], uap->a[4])));
}


static void
mig_server(struct thread *td, struct ktask *t, struct kport *dest, struct kmsg *m)
{
	uint8_t *d = m->data;
	int id = (int)rd32(d, 20);
	uint32_t which;

	if (mig_info(td, t, dest, m, id))
		return;
	if (dest->kind == KP_HOST && (id == 412 || id == 413)) {	/* host_get_special_port / host_set_special_port (host_priv.defs) */
		host_special(td, t, dest, m, id);
		return;
	}
	/* host_set_atm_diagnostic_flag(host, flag): diagnosticd and `log` set the word of the comm page that libsystem_trace reads (streaming).  XNU wants the
	 * entitlement com.apple.private.set-atm-diagnostic-flag (KERN_NO_ACCESS without it); a program of pearOS has no signature, so one without a signature
	 * is allowed when it runs as root */
	if (dest->kind == KP_HOST && id == 225) {
		bool ok = darwin_has_signature(td) ? darwin_entitled(td, "com.apple.private.set-atm-diagnostic-flag") : td->td_ucred->cr_uid == 0;

		if (ok && m->size >= 36)
			darwin_commpage_set_atm_config(rd32(d, 32));
		mig_reply(t, m, id, !ok ? 8 /* KERN_NO_ACCESS */ : m->size < 36 ? -304 /* MIG_BAD_ARGUMENTS */ : 0, NULL, NULL, 0, NULL, 0);
		return;
	}
	if (dest->kind == KP_HOST && id == 205) {			/* host_get_io_main(host, *io_main): the port of IOKit (the programs that look for a display, a HID device or a GPU ask for it first) */
		struct kport *ip = kp_new(KP_IOKIT);

		mig_reply(t, m, id, 0, ip, NULL, 0, NULL, 0);
		kp_unref(ip);
		return;
	}
	if (dest->kind == KP_IOKIT || dest->kind == KP_IOOBJ) {			/* IOKit's routines (the subsystem 2800): the registry of io_serve */
		if (darwin_debug >= 1) {
			char txt[161];
			uint32_t k, n = 0;

			/* the printable text of the request (the matching dictionary, the path or the class name travel as text) */
			for (k = 24; k < m->size && n < 160; k++)
				txt[n++] = (d[k] >= 32 && d[k] < 127) ? (char)d[k] : '.';
			for (k = 0; k < (uint32_t)m->nool && n < 160; k++)
				if (m->ool[k].type == 1 && m->ool[k].data != NULL) {
					uint32_t q;

					txt[n++] = '|';
					for (q = 0; q < m->ool[k].size && n < 160; q++)
						txt[n++] = (m->ool[k].data[q] >= 32 && m->ool[k].data[q] < 127) ? (char)m->ool[k].data[q] : '.';
				}
			txt[n] = 0;
			printf("darwinator: %s[%d]: IOKit request %d (size %u, %d ool): %s\n", td->td_proc->p_comm, td->td_proc->p_pid, id, m->size, m->nool, txt);
		}
		io_serve(t, dest, m, id);
		return;
	}
	/* task identity tokens (XNU 21+): task_create_identity_token(task) 3457 gives a port that names the task without being its control port; a server that got
	 * the token from a client asks task_identity_token_get_task_port(token, flavor) 3458 for the task's port (coreservicesd does, to map its shared "universe"
	 * into the client: CarbonCore aborts when it cannot).  Ids read from the stubs of libsystem_kernel on the Mac (0xd81, 0xd82). */
	if (dest->kind == KP_TASK && id == 3457) {
		struct proc *tp = dest->kp != NULL ? dest->kp : td->td_proc;
		struct kport *tok = kp_new(KP_TOKEN);

		tok->kp = tp; tok->kpid = tp->p_pid;
		mig_reply(t, m, id, 0, tok, NULL, 0, NULL, 0);
		kp_unref(tok);
		return;
	}
	if (dest->kind == KP_TOKEN) {
		struct ktask *tt; struct kent *te;

		if (id != 3458) { mig_reply(t, m, id, 0x10000 - 303, NULL, NULL, 0, NULL, 0); return; }
		struct proc *pp = pfind(dest->kpid);			/* by pid: the process the token names may be gone (its proc structure with it) */

		if (pp != NULL) PROC_UNLOCK(pp);
		if (pp == NULL || pp != dest->kp || (tt = kt_task(pp)) == NULL || (te = ent_by_name(tt, NAME_TASK_SELF)) == NULL) {
			mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0);
			return;
		}
		mig_reply(t, m, id, 0, te->port, NULL, 0, NULL, 0);
		return;
	}
	if (dest->kind == KP_HOST && id == 415) {	/* host_get_exception_ports: the port of mach_host_self() is not the privileged one, and there are no host exception ports */
		mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0);
		return;
	}
	if (dest->kind != KP_TASK && !(dest->kind == KP_HOST && id == 206)) {
		mig_reply(t, m, id, -303 /* MIG_BAD_ID */, NULL, NULL, 0, NULL, 0);
		return;
	}
	switch (id) {
	case 3825:				/* mach_make_memory_entry_64(task, *size, offset, permission, *object_handle, parent): a port for the pages of the task from the address `offset` */
	case 4817:				/* mach_make_memory_entry (the same, in mach_vm.defs) */
		{
			struct proc *tp = dest->kind == KP_TASK && dest->kp != NULL ? dest->kp : td->td_proc;
			uint64_t size = m->size >= 56 ? *(uint64_t *)(d + 48) : 0, off = m->size >= 64 ? *(uint64_t *)(d + 56) : 0;
			int perm = m->size >= 68 ? (int)rd32(d, 64) : 0;
			struct kport *ep;
			struct vm_map *map;
			vm_map_entry_t e;
			struct kmsg *r;
			uint8_t *rd;

			if (m->size < 68 || size == 0 || m->reply.port == NULL || m->reply.port->dead) {
				mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0);
				break;
			}
			if (tp->p_vmspace == NULL) { mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0); break; }
			map = &tp->p_vmspace->vm_map;
			if ((perm & 0x20000) != 0) {			/* MAP_MEM_NAMED_CREATE: new memory, no address of the task: the pages of an object of the VM that the entry holds (CoreAnimation makes the backing stores of its layers this way: a Shmem of 0x2180 bytes for the text of a SwiftUI view) */
				ep = kp_new(KP_MEMENT);
				ep->mobj = vm_object_allocate(OBJT_DEFAULT, OFF_TO_IDX(round_page(size)));
				ep->moff = 0;
				ep->msize = round_page(size);
				ep->mprot = VM_PROT_READ | VM_PROT_WRITE;
				if (darwin_debug >= 1)
					printf("darwinator: %s[%d]: memory entry (named create) of %#lx bytes\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)size);
			} else {
			{	/* memory that was allocated but never touched has no object yet (FreeBSD makes it at the first fault; XNU makes the entry of untouched memory all the
				 * same: coreservicesd shares its "universe" this way before writing it): vm_map_lookup backs an anonymous entry with an object.  A private
				 * anonymous mapping is copy-on-write (MAP_ENTRY_NEEDS_COPY) until its first write: a read lookup would give an object that the next write of the
				 * owner shadows, and the owner would write into the shadow while the entry kept the old pages (the client saw an empty universe).  A write
				 * lookup does that copy now, so the entry and the owner share the one object from here on, as on XNU. */
				vm_map_t lm = map; vm_map_entry_t le; vm_object_t lo; vm_pindex_t lpi; vm_prot_t lpr; boolean_t lw;

				if (vm_map_lookup(&lm, (vm_offset_t)off, VM_PROT_READ | VM_PROT_WRITE, &le, &lo, &lpi, &lpr, &lw) == KERN_SUCCESS)
					vm_map_lookup_done(lm, le);
				else if ((lm = map, vm_map_lookup(&lm, (vm_offset_t)off, VM_PROT_READ, &le, &lo, &lpi, &lpr, &lw)) == KERN_SUCCESS)
					vm_map_lookup_done(lm, le);
			}
			vm_map_lock_read(map);
			if (!vm_map_lookup_entry(map, (vm_offset_t)off, &e) || (e->eflags & MAP_ENTRY_IS_SUB_MAP) != 0 || e->object.vm_object == NULL ||
			    off + size > e->end) {
				vm_map_unlock_read(map);
				if (darwin_debug >= 1)
					printf("darwinator: %s[%d]: memory entry of %#lx+%#lx refused (permission %#x): no such memory\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)off, (u_long)size, perm);
				mig_reply(t, m, id, KERN_INVALID_ADDRESS, NULL, NULL, 0, NULL, 0);
				break;
			}
			ep = kp_new(KP_MEMENT);
			ep->mobj = e->object.vm_object;
			vm_object_reference(ep->mobj);
			VM_OBJECT_WLOCK(ep->mobj);			/* the object is no longer private to its one mapping: when that is removed (the server frees its buffer after it has sent the entry) the pages must stay */
			vm_object_clear_flag(ep->mobj, OBJ_ONEMAPPING);
			VM_OBJECT_WUNLOCK(ep->mobj);
			ep->moff = e->offset + (off - e->start);
			ep->msize = round_page(size);			/* an entry is made of pages: Apple rounds its size up (the stub that reads it sees 0x1000 for 0x7c0 bytes) */
			ep->mprot = (int)(e->protection & VM_PROT_ALL);
			vm_map_unlock_read(map);
			if (darwin_debug >= 1)
				printf("darwinator: %s[%d]: memory entry of %#lx+%#lx (permission %#x): made\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)off, (u_long)size, perm);
			}
			if (darwin_debug >= 2)
				printf("darwinator: %s[%d]: memory entry of %#lx+%#lx: object %p type %d size %ju pages, offset %#lx, eflags %#x, prot %d\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)off, (u_long)size, ep->mobj, ep->mobj->type, (uintmax_t)ep->mobj->size, (u_long)ep->moff, (unsigned)e->eflags, ep->mprot);
			/* the reply: a complex message with the port (a send right) and the size */
			r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->data = rd = malloc(56, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->size = 56;
			wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
			wr32(rd, 4, 56); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
			r->carry[0].port = ep; r->carry[0].disp = MM_MOVE_SEND; r->carry[0].nameoff = 28;
			r->ncarry = 1;
			rd[28 + 10] = MM_MOVE_SEND; rd[28 + 11] = 0;
			wr32(rd, 44, 1);					/* NDR */
			*(uint64_t *)(rd + 48) = size;
			TAILQ_INSERT_TAIL(&m->reply.port->q, r, link);
			m->reply.port->qn++; kq_post(m->reply.port);
			mq_wake(m->reply.port);
		}
		break;
	case 4811:				/* mach_vm_map(task, *address, size, mask, flags, object, offset, copy, cur, max, inherit) with an object: the pages of a memory entry mapped into the task */
		{
			struct proc *tp = dest->kind == KP_TASK && dest->kp != NULL ? dest->kp : td->td_proc;
			struct kport *op = m->ncarry == 1 ? m->carry[0].port : NULL;
			uint64_t addr = m->size >= 56 ? *(uint64_t *)(d + 48) : 0, size = m->size >= 64 ? *(uint64_t *)(d + 56) : 0;
			uint32_t flags = m->size >= 76 ? rd32(d, 72) : 0;
			uint64_t offset = m->size >= 84 ? *(uint64_t *)(d + 76) : 0;
			int copy = m->size >= 88 ? (int)rd32(d, 84) : 0;
			int cur = m->size >= 92 ? (int)rd32(d, 88) : 0, max = m->size >= 96 ? (int)rd32(d, 92) : 0;
			vm_offset_t va = (vm_offset_t)addr;
			struct vm_map *map;
			int rv;

			if (op == NULL && m->size >= 100 && size != 0 && tp->p_vmspace != NULL) {	/* no object (MACH_PORT_NULL): new zero-filled memory, as mach_vm_map does (flags: ANYWHERE 1, PURGABLE 2, the tag in the top byte; CoreAnimation allocates the buffers of its backing stores this way) */
				struct vm_object *no;
				uint64_t out64;
				uint32_t inh;

				map = &tp->p_vmspace->vm_map;
				no = vm_object_allocate(OBJT_DEFAULT, OFF_TO_IDX(round_page(size)));
				if ((flags & 1) != 0)
					va = 0x200000000ULL;
				inh = rd32(d, 96);				/* VM_INHERIT_SHARE 0, COPY 1 (the default of a caller), NONE 2: what a fork does with the region */
				if ((flags & 1) == 0 && (flags & 0x4000) != 0)	/* VM_FLAGS_OVERWRITE at a fixed address: what is mapped there is replaced (WTF's makePagesFreezable does it over its own pages) */
					rv = vm_map_fixed(map, no, 0, va, round_page(size),
					    (vm_prot_t)((cur ? cur : (VM_PROT_READ | VM_PROT_WRITE)) & VM_PROT_ALL), (vm_prot_t)(VM_PROT_ALL), inh == 0 ? MAP_INHERIT_SHARE : 0);
				else
					rv = vm_map_find(map, no, 0, &va, round_page(size), 0, (flags & 1) != 0 ? VMFS_ANY_SPACE : VMFS_NO_SPACE,
					    (vm_prot_t)((cur ? cur : (VM_PROT_READ | VM_PROT_WRITE)) & VM_PROT_ALL), (vm_prot_t)(VM_PROT_ALL), inh == 0 ? MAP_INHERIT_SHARE : 0);
				if (rv != KERN_SUCCESS) {
					vm_object_deallocate(no);
					mig_reply(t, m, id, rv == KERN_NO_SPACE ? 3 : KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0);
					break;
				}
				if (inh == 2)
					(void)vm_map_inherit(map, va, va + round_page(size), VM_INHERIT_NONE);
				if (darwin_debug >= 1)
					printf("darwinator: %s[%d]: vm_map without an object: %#lx bytes at %#lx (flags %#x)\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)size, (u_long)va, flags);
				out64 = va;
				mig_reply_data(m, id, 0, &out64, 8);
				break;
			}
			if (m->size < 100 || op == NULL || op->kind != KP_MEMENT || op->mobj == NULL || size == 0 || offset + size > op->msize || tp->p_vmspace == NULL) {
				if (darwin_debug >= 1)
					printf("darwinator: %s[%d]: vm_map of an entry refused: msg size %u, port %p kind %d, size %#lx offset %#lx, entry size %#lx\n", td->td_proc->p_comm, td->td_proc->p_pid, m->size, op, op ? op->kind : -1, (u_long)size, (u_long)offset, op ? (u_long)op->msize : 0);
				mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0);
				break;
			}
			map = &tp->p_vmspace->vm_map;
			vm_object_reference(op->mobj);				/* the mapping keeps its own reference */
			if ((flags & 1) != 0)					/* VM_FLAGS_ANYWHERE: above the 4 GB of the zero page of a Mach-O program (the address 0x1000 is not good for a pointer) */
				va = 0x200000000ULL;
			rv = vm_map_find(map, op->mobj, op->moff + offset, &va, round_page(size), 0, (flags & 1) != 0 ? VMFS_ANY_SPACE : VMFS_NO_SPACE,
			    (vm_prot_t)(cur & VM_PROT_ALL), (vm_prot_t)((max | cur) & VM_PROT_ALL), copy ? MAP_COPY_ON_WRITE : MAP_INHERIT_SHARE);
			if (darwin_debug >= 2)
				printf("darwinator: %s[%d]: vm_map of an entry: va %#lx size %#lx offset %#lx (entry offset %#lx, entry size %#lx) flags %#x cur %d max %d copy %d -> rv %d\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)va, (u_long)size, (u_long)offset, (u_long)op->moff, (u_long)op->msize, flags, cur, max, copy, rv);
			if (rv != KERN_SUCCESS) {
				vm_object_deallocate(op->mobj);
				mig_reply(t, m, id, rv == KERN_NO_SPACE ? 3 : KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0);
				break;
			}
			{
				uint64_t out64 = va;

				mig_reply_data(m, id, 0, &out64, 8);
			}
		}
		break;
	case 4813:				/* mach_vm_remap(target, *address, size, mask, flags, src_task, src_address, copy, inheritance) -> address, cur, max: here always a copy of the pages (libobjc's trampolines: a page of code seen at other addresses) */
	case 3813:				/* vm_remap: the same */
	case 4821:				/* mach_vm_remap_new (dyld's RemoteBuffer): the same request up to `copy`; cur and max protection go in as well, the reply is the same */
		{
			struct proc *tp = dest->kind == KP_TASK && dest->kp != NULL ? dest->kp : td->td_proc;
			struct kport *sp = m->ncarry == 1 ? m->carry[0].port : NULL;
			uint64_t addr = m->size >= 56 ? rd64(d, 48) : 0, size = m->size >= 64 ? rd64(d, 56) : 0, srcaddr = m->size >= 84 ? rd64(d, 76) : 0;
			uint32_t flags = m->size >= 76 ? rd32(d, 72) : 0;
			uint8_t *kb;
			int error, prot = 0, maxprot = 0;
			struct vm_map *map;
			vm_map_entry_t ent;

			uint32_t copyflag = m->size >= 88 ? rd32(d, 84) : 1;

			/* the source may be another task by its port (task_peek of the Swift remote mirror and of CoreSymbolication): a copy of its pages at the time of the call */
			bool remote = sp != NULL && sp->kind == KP_TASK && sp->kp != NULL && sp->kp != td->td_proc;

			if (m->size < 92 || sp == NULL || sp->kind != KP_TASK || tp != td->td_proc || size == 0 || (copyflag != 0 && size > (remote ? 64U << 20 : 4U << 20))) {
				mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0);
				break;
			}
			/* mach_vm_remap_new keeps the offset of an unaligned source: the pages that cover it are mapped and the address is that of the byte asked for (26.7.2) */
			uint64_t off = id == 4821 ? srcaddr & PAGE_MASK : 0;

			size = round_page(off + size);
			map = &tp->p_vmspace->vm_map;
			if (copyflag == 0 && !remote) {		/* the same pages at both addresses (see vm_remap_share) */
				int sprot = 0, smax = 0;
				uint64_t saddr = addr;

				error = vm_remap_share(map, trunc_page(srcaddr), size, flags, &saddr, &sprot, &smax);
				if (error == 0) {
					uint8_t out[16];

					if (darwin_debug >= 1)
						printf("darwinator: %s[%d]: vm_remap of %#lx (%#lx bytes) shared at %#lx flags %#x\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)srcaddr, (u_long)size, (u_long)saddr, flags);
					saddr += off;
					memcpy(out, &saddr, 8); wr32(out, 8, (uint32_t)sprot); wr32(out, 12, (uint32_t)smax);
					mig_reply_data(m, id, 0, out, 16);
					break;
				}
				if (error != EOPNOTSUPP) { mig_reply(t, m, id, error == ENOMEM ? 3 : KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0); break; }
				if (size > (4U << 20)) { mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0); break; }
			}
			struct proc *src = td->td_proc;
			struct vmspace *svm;

			if (remote) {		/* by pid: the process the port names may be gone */
				struct proc *pp = pfind(sp->kpid);

				src = NULL;
				if (pp != NULL) {
					if (pp == sp->kp) { _PHOLD(pp); src = pp; }
					PROC_UNLOCK(pp);
				}
				if (src == NULL) { mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0); break; }
			}
			if ((svm = vmspace_acquire_ref(src)) != NULL) {
				vm_map_lock_read(&svm->vm_map);
				if (vm_map_lookup_entry(&svm->vm_map, trunc_page(srcaddr), &ent)) { prot = ent->protection & VM_PROT_ALL; maxprot = ent->max_protection & VM_PROT_ALL; }
				vm_map_unlock_read(&svm->vm_map);
				vmspace_free(svm);
			}
			if (prot == 0) {
				if (remote) PRELE(src);
				mig_reply(t, m, id, KERN_INVALID_ADDRESS, NULL, NULL, 0, NULL, 0);
				break;
			}
			kb = malloc(size, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			sx_xunlock(&km_sx);
			if (remote) {
				error = proc_readmem(td, src, (vm_offset_t)trunc_page(srcaddr), kb, size) == (ssize_t)size ? 0 : EFAULT;
				PRELE(src);
			} else
				error = copyin((void *)(uintptr_t)trunc_page(srcaddr), kb, size);
			if (error == 0 && (flags & 1) != 0)
				error = user_alloc(td, size, &addr);
			if (error == 0)
				error = copyout(kb, (void *)(uintptr_t)addr, size);
			if (error == 0 && (prot & VM_PROT_WRITE) == 0) {
				struct mprotect_args ma = { .addr = (void *)(uintptr_t)addr, .len = size, .prot = prot & 7 };

				error = sys_mprotect(td, &ma);
			}
			sx_xlock(&km_sx);
			free(kb, M_DARWIN_IPC);
			if (darwin_debug >= 1)
				printf("darwinator: %s[%d]: vm_remap of %#lx (%#lx bytes, prot %d) to %#lx flags %#x: error %d\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)srcaddr, (u_long)size, prot, (u_long)addr, flags, error);
			if (error != 0) { mig_reply(t, m, id, KERN_INVALID_ADDRESS, NULL, NULL, 0, NULL, 0); break; }
			{
				uint8_t out[16];

				addr += off;
				memcpy(out, &addr, 8); wr32(out, 8, (uint32_t)prot); wr32(out, 12, (uint32_t)maxprot);
				mig_reply_data(m, id, 0, out, 16);
			}
		}
		break;
	case 3409:				/* task_get_special_port(task, which): the reply carries a send right */
	case 3410:				/* task_set_special_port(task, which, port): the request carries the right */
		{
			/* The task is the sender's own, or another one by its task port (task_for_pid: launchctl bsexec reads the bootstrap port of a process and sets it on itself); another
			 * task's ports are for the same user or root, as XNU's task_for_pid is. */
			struct ktask *tt = t;
			bool setp = id == 3410;
			struct kport *sp;

			which = setp ? (m->size >= 52 ? rd32(d, 48) : 99) : (m->size >= 36 ? rd32(d, 32) : 99);
			if (dest->kind == KP_TASK && dest->kp != NULL && dest->kp != td->td_proc) {
				struct proc *pp = pfind(dest->kpid);	/* by pid: the process the port names may be gone (its proc structure with it) */
				bool ok = false;

				if (pp != NULL) {
					ok = pp == dest->kp && (td->td_ucred->cr_uid == 0 || td->td_ucred->cr_uid == pp->p_ucred->cr_uid);
					PROC_UNLOCK(pp);
				}
				if (!ok || (tt = kt_task(dest->kp)) == NULL) {
					mig_reply(t, m, id, ok ? KERN_NO_SPACE : KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0);
					break;
				}
			}
			if (!setp) {
				if (darwin_debug >= 1) printf("darwinator: %s[%d]: task_get_special_port %d (special %p kind %d, boot_global %p)\n", td->td_proc->p_comm, td->td_proc->p_pid, which, which < 8 ? tt->special[which] : NULL, which < 8 && tt->special[which] ? tt->special[which]->kind : -1, boot_global);
				sp = which < 8 ? tt->special[which] : NULL;
				/* no bootstrap port of its own (not started by a launchd), a placeholder, or the system's port that died with its launchd: the live launchd of the system.  The port
				 * of a private domain that died stays: the tasks of that tree have no launchd any more, as on XNU. */
				if (which == 4 && boot_global != NULL && !boot_global->dead && (sp == NULL || sp->kind == KP_BOOTSTRAP || (sp->dead && sp->bglobal))) {
					if (sp != NULL) kp_unref(sp);
					tt->special[4] = boot_global; boot_global->refs++;
				}
				if (which == 4 && tt->special[4] == NULL)		/* the bootstrap port: nobody serves it, but libxpc needs one to exist (a real launchd is a program of user space) */
					tt->special[4] = kp_new(KP_BOOTSTRAP);
				if (sp == NULL && (which == 2 || (which == 3 && tt == t))) {	/* TASK_HOST_PORT; TASK_NAME_PORT of oneself: the task port (there are no name ports) */
					struct kent *se = ent_by_name(tt, which == 2 ? NAME_HOST_SELF : NAME_TASK_SELF);

					if (se != NULL) { mig_reply(t, m, id, 0, se->port, NULL, 0, NULL, 0); break; }
				}
				if (which >= 1 && which <= 15 && (which > 7 || tt->special[which] == NULL)) {	/* a valid special port that is not set: success, with a null port */
					if (m->reply.port != NULL && !m->reply.port->dead) {
						struct kmsg *r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
						uint8_t *rd = r->data = malloc(40, M_DARWIN_IPC, M_WAITOK | M_ZERO);

						r->size = 40;
						wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
						wr32(rd, 4, 40); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
						rd[28 + 10] = MM_MOVE_SEND; rd[28 + 11] = 0;
						TAILQ_INSERT_TAIL(&m->reply.port->q, r, link);
						m->reply.port->qn++; kq_post(m->reply.port);
						mq_wake(m->reply.port);
					}
					break;
				}
				if (which < 1 || which > 7 || tt->special[which] == NULL) { mig_reply(t, m, id, which > 7 || which < 1 ? KERN_INVALID_ARGUMENT : KERN_FAILURE, NULL, NULL, 0, NULL, 0); break; }
				mig_reply(t, m, id, 0, tt->special[which], NULL, 0, NULL, 0);
				break;
			}
			if (darwin_debug >= 1) printf("darwinator: %s[%d]: task_set_special_port %d kind %d boot_global %p%s\n", td->td_proc->p_comm, td->td_proc->p_pid, which, m->ncarry ? m->carry[0].port->kind : -1, boot_global, boot_global && boot_global->dead ? " (dead)" : "");
			if (m->ncarry != 1 || which < 1 || which > 7) { mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0); break; }
			if (which == 4 && m->carry[0].port != NULL && m->carry[0].port->kind == KP_PORT) {
				struct kport *np = m->carry[0].port;
				int inset;
				bool serves = tt != t ? false : port_receiver_pid(np, &inset) == td->td_proc->p_pid;	/* the task that sets its own bootstrap port holds the receive right of it: it is a launchd */

				if (td->td_ucred->cr_uid == 0 && (boot_global == NULL || boot_global->dead)) {	/* the first root launchd is the system's */
					if (boot_global != NULL) kp_unref(boot_global);
					boot_global = np; np->refs++; np->bglobal = true;
					serves = true; system_launchd_pid = td->td_proc->p_pid;
					if (darwin_debug >= 1) printf("darwinator: %s[%d] is now the launchd (bootstrap port)\n", td->td_proc->p_comm, td->td_proc->p_pid);
				} else if (serves && darwin_debug >= 1)
					printf("darwinator: %s[%d] is the launchd of a private bootstrap domain\n", td->td_proc->p_comm, td->td_proc->p_pid);
				if (serves)
					domroot_set(td->td_proc->p_pid, true);
			}
			if (tt->special[which] != NULL) kp_unref(tt->special[which]);
			tt->special[which] = m->carry[0].port; m->carry[0].port = NULL; m->ncarry = 0;	/* the right moves into the slot */
			mig_reply(t, m, id, 0, NULL, NULL, 0, NULL, 0);
		}
		break;
	case 3213:				/* mach_port_request_notification(task, name, variant, sync, notify): port-destroyed (69), no-senders (70) and dead-name (72); the reply has no previous port */
		{
			struct kent *e = m->size >= 60 ? ent_by_name(t, rd32(m->data, 48)) : NULL;
			uint32_t variant = m->size >= 60 ? rd32(m->data, 52) : 0;

			if (e == NULL) { mig_reply(t, m, id, KERN_INVALID_NAME, NULL, NULL, 0, NULL, 0); break; }
			if (variant == 70 && m->ncarry == 1 && m->carry[0].port != NULL && e->port->ns_port == NULL && !e->port->dead) {
				e->port->ns_port = m->carry[0].port; m->carry[0].port->refs++;
				e->port->ns_sync = rd32(m->data, 56);	/* sync: the make-send count from which it may fire */
				ns_mark(e->port);
				ns_check();			/* no sender and the count reached: it is sent now; else it waits for the senders to go */
			}
			if (variant == 69 && m->ncarry == 1 && m->carry[0].port != NULL && e->recv && e->port->pd_port == NULL) {
				e->port->pd_port = m->carry[0].port; m->carry[0].port->refs++;
			}
			if (variant == 72 && m->ncarry == 1 && m->carry[0].port != NULL) {
				struct kport *tp = e->port;

				if (tp->dead && !e->recv)
					notify_dead_name(m->carry[0].port, e->name);
				else if (tp->dn_port == NULL) {
					tp->dn_port = m->carry[0].port; m->carry[0].port->refs++;
					tp->dn_name = e->name;
				}
			}
			if (m->reply.port != NULL && !m->reply.port->dead) {		/* a complex reply with a null port descriptor */
				struct kmsg *r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
				uint8_t *rd = r->data = malloc(40, M_DARWIN_IPC, M_WAITOK | M_ZERO);

				r->size = 40;
				wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
				wr32(rd, 4, 40); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
				rd[28 + 10] = MM_MOVE_SEND_ONCE; rd[28 + 11] = 0;
				TAILQ_INSERT_TAIL(&m->reply.port->q, r, link);
				m->reply.port->qn++; kq_post(m->reply.port);
				mq_wake(m->reply.port);
			}
		}
		break;
	case 3211:				/* mach_port_get_set_status(task, set, *members[], *membersCnt): an out-of-line array of names */
		{
			struct kent *se = m->size >= 36 ? ent_by_name(t, rd32(m->data, 32)) : NULL;
			struct kport *rp = m->reply.port;
			struct kmsg *r;
			uint8_t *rd;
			uint32_t *nm, cnt = 0;
			int i;

			if (se == NULL || !se->recv || se->port->kind != KP_SET) { mig_reply(t, m, id, se == NULL ? KERN_INVALID_NAME : KERN_INVALID_RIGHT, NULL, NULL, 0, NULL, 0); break; }
			if (rp == NULL || rp->dead)
				break;
			nm = malloc(KE_CNT(t) * 4 + 4, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			for (i = 0; i < KE_CNT(t); i++)
				if (KENT(t, i)->used && KENT(t, i)->recv && KENT(t, i)->port->kind == KP_PORT && pset_has(KENT(t, i)->port, se->port))
					nm[cnt++] = KENT(t, i)->name;
			r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->data = rd = malloc(56, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->size = 56;
			wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
			wr32(rd, 4, 56); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
			r->ool[0].type = 1; r->ool[0].off = 28; r->ool[0].size = cnt * 4; r->ool[0].data = (uint8_t *)nm;
			r->nool = 1;
			wr32(rd, 28 + 12, cnt * 4); rd[28 + 11] = 1;
			wr32(rd, 52, cnt);
			MQ_ENQ(&rp->q, r);
			rp->qn++; kq_post(rp);
			mq_wake(rp);
		}
		break;
	case 3200:				/* mach_port_names(task, *names[], *namesCnt, *types[], *typesCnt): two out-of-line arrays */
		{
			struct kmsg *r;
			struct kport *rp = m->reply.port;
			uint8_t *rd;
			uint32_t *nm, *ty, n = 0;
			int i;

			if (rp == NULL || rp->dead)
				break;
			nm = malloc(KE_CNT(t) * 4 + 4, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			ty = malloc(KE_CNT(t) * 4 + 4, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			for (i = 0; i < KE_CNT(t); i++)
				if (KENT(t, i)->used) { nm[n] = KENT(t, i)->name; ty[n] = entry_type(KENT(t, i)); n++; }
			r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->data = rd = malloc(76, M_DARWIN_IPC, M_WAITOK | M_ZERO);
			r->size = 76;
			wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
			wr32(rd, 4, 76); wr32(rd, 20, id + 100); wr32(rd, 24, 2);
			r->ool[0].type = 1; r->ool[0].off = 28; r->ool[0].size = n * 4; r->ool[0].data = (uint8_t *)nm;
			r->ool[1].type = 1; r->ool[1].off = 44; r->ool[1].size = n * 4; r->ool[1].data = (uint8_t *)ty;
			r->nool = 2;
			wr32(rd, 28 + 12, n * 4); rd[28 + 11] = 1;
			wr32(rd, 44 + 12, n * 4); rd[44 + 11] = 1;
			wr32(rd, 68, n); wr32(rd, 72, n);
			MQ_ENQ(&rp->q, r);
			rp->qn++; kq_post(rp);
			mq_wake(rp);
		}
		break;
	case 206:				/* host_get_clock_service(host, clock_id (0 system, 1 calendar), *clock): the reply carries a send right to a clock port */
		{
			struct kport *cp = kp_new(KP_CLOCK);

			cp->kpid = m->size >= 36 ? (rd32(m->data, 32) == 1 ? 1 : 0) : 0;
			mig_reply(t, m, id, 0, cp, NULL, 0, NULL, 0);
			kp_unref(cp);
		}
		break;
	case 3436:				/* task_suspend2(task, *token): a send-once right that stands for the suspension; task_resume2 on it or its end resumes */
		{
			struct kport *tok;

			if (dest->kind != KP_TASK || dest->kp == NULL) { mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0); break; }
			if (m->reply.port == NULL || m->reply.port->dead) break;
			{
				int kr = darwin_task_suspend(td, dest->kpid, 0);

				if (kr != 0) { mig_reply(t, m, id, kr, NULL, NULL, 0, NULL, 0); break; }
			}
			tok = kp_new(KP_TASK); tok->kp = dest->kp; tok->kpid = dest->kpid; tok->susp = true;	/* the message holds the reference that kp_new gave */
			{	/* task_suspension_token_t is a send-once right (mach_types.defs): mig_reply gives send rights only */
				struct kmsg *r = malloc(sizeof(*r), M_DARWIN_IPC, M_WAITOK | M_ZERO);
				uint8_t *rd = r->data = malloc(40, M_DARWIN_IPC, M_WAITOK | M_ZERO);

				r->size = 40;
				wr32(rd, 0, MACH_MSGH_BITS_COMPLEX | MM_MOVE_SEND_ONCE);
				wr32(rd, 4, 40); wr32(rd, 20, id + 100); wr32(rd, 24, 1);
				r->carry[0].port = tok; r->carry[0].disp = MM_MOVE_SEND_ONCE; r->carry[0].nameoff = 28;
				r->ncarry = 1;
				rd[28 + 10] = 18; rd[28 + 11] = 0;
				MQ_ENQ(&m->reply.port->q, r);
				m->reply.port->qn++; kq_post(m->reply.port);
				mq_wake(m->reply.port);
			}
			break;
		}
	case 3402:				/* task_threads(task, *threads[], *count): a port for every thread */
		{
			struct kport *arr[64];
			lwpid_t tids[64];
			struct proc *tp = dest->kind == KP_TASK && dest->kp != NULL ? dest->kp : td->td_proc;
			struct thread *tdx;
			uint32_t n = 0;
			int i;

			PROC_LOCK(tp);
			FOREACH_THREAD_IN_PROC(tp, tdx) {
				if (n < 64)
					tids[n++] = tdx->td_tid;
			}
			PROC_UNLOCK(tp);
			for (i = 0; i < (int)n; i++) {
				arr[i] = kp_new(KP_THREAD);
				arr[i]->kp = tp; arr[i]->kpid = tids[i];
			}
			mig_reply(t, m, id, 0, NULL, NULL, 0, arr, n);
			for (i = 0; i < (int)n; i++)
				kp_unref(arr[i]);
		}
		break;
	case 3403:				/* mach_ports_register(task, ports[], count): up to 3 ports that the children get */
		if (m->nool != 1 || m->ool[0].type != 2 || m->ool[0].count > 3) { mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0); break; }
		{
			uint32_t j;

			for (j = 0; j < 3; j++) { if (t->reg[j] != NULL) kp_unref(t->reg[j]); t->reg[j] = j < m->ool[0].count ? m->ool[0].ports[j] : NULL; if (j < m->ool[0].count) m->ool[0].ports[j] = NULL; }
		}
		mig_reply(t, m, id, 0, NULL, NULL, 0, NULL, 0);
		break;
	case 3404:				/* mach_ports_lookup(task): the registered ports, as an array in the caller */
		{
			uint32_t j, n = 0;
			struct kport *arr[3];

			for (j = 0; j < 3; j++) if (t->reg[j] != NULL) arr[n++] = t->reg[j];
			mig_reply(t, m, id, 0, NULL, NULL, 0, arr, n);
		}
		break;
	case 3418:				/* semaphore_create(task, policy, value): the reply carries a send right to a new semaphore */
		{
			struct kport *sp = kp_new(KP_SEM);

			sp->count = m->size >= 40 ? (int)rd32(d, 36) : 0;
			mig_reply(t, m, id, 0, sp, NULL, 0, NULL, 0);
			kp_unref(sp);
		}
		break;
	case 3419:				/* semaphore_destroy(task, semaphore): the semaphore comes as a port descriptor */
		if (m->ncarry == 1 && m->carry[0].port != NULL && m->carry[0].port->kind == KP_SEM) {
			m->carry[0].port->dead = true;
			mq_wake(m->carry[0].port);
			mig_reply(t, m, id, 0, NULL, NULL, 0, NULL, 0);
		} else
			mig_reply(t, m, id, KERN_INVALID_ARGUMENT, NULL, NULL, 0, NULL, 0);
		break;
	default:
		mig_reply(t, m, id, -303, NULL, NULL, 0, NULL, 0);	/* MIG_BAD_ID */
		break;
	}
}

/* ---- what exec notes of a task ---- */

void
darwin_exec_info(struct proc *p, uint64_t addr, uint64_t size, const uint8_t *uuid)
{
	struct ktask *t;

	sx_xlock(&km_sx);
	if ((t = kt_task(p)) != NULL) {
		t->dyld_addr = addr; t->dyld_size = size; t->dyld_final = false;
		memcpy(t->uuid, uuid, 16);
	}
	sx_xunlock(&km_sx);
}

/* The loader copies the segments of the executable into memory of their own, where XNU maps the file: this is how proc_info still names the file of such a region */
void
darwin_exec_image(struct proc *p, uint64_t lo, uint64_t hi)
{
	struct ktask *t;

	sx_xlock(&km_sx);
	if ((t = kt_task(p)) != NULL) {
		t->exe_lo = lo; t->exe_hi = hi;
	}
	sx_xunlock(&km_sx);
}

bool
darwin_exec_image_range(struct proc *p, uint64_t *lo, uint64_t *hi)
{
	struct ktask *t;
	*lo = *hi = 0;
	sx_xlock(&km_sx);
	if ((t = kt_get(p, false)) != NULL) {
		*lo = t->exe_lo; *hi = t->exe_hi;
	}
	sx_xunlock(&km_sx);
	return (*hi > *lo);
}

/* XNU task_set_dyld_info: dyld in the shared cache moves the address once, after that it is final */
int
darwin_set_dyld_info(struct proc *p, uint64_t addr, uint64_t size)
{
	struct ktask *t;
	int error = EINVAL;

	if (addr + size < addr)
		return (EINVAL);
	sx_xlock(&km_sx);
	if ((t = kt_task(p)) != NULL && !t->dyld_final) {
		t->dyld_final = (addr != 0 || size != 0) && (t->dyld_addr != 0 || t->dyld_size != 0);
		t->dyld_addr = addr; t->dyld_size = size;
		error = 0;
	}
	sx_xunlock(&km_sx);
	return (error);
}

void
darwin_exe_uuid(struct proc *p, uint8_t *uuid)
{
	struct ktask *t;

	memset(uuid, 0, 16);
	sx_xlock(&km_sx);
	if ((t = kt_get(p, false)) != NULL)
		memcpy(uuid, t->uuid, 16);
	sx_xunlock(&km_sx);
}

/* ---- fork and exit ---- */

static void
darwin_mach_fork(void *arg __unused, struct proc *p1, struct proc *p2, int flags __unused)
{
	struct ktask *t1, *t2;
	int i;

	darwin_susp_newthread(FIRST_THREAD_IN_PROC(p2));
	darwin_iopolicy_fork(p1, p2);
	darwin_macpol_fork(p1, p2);
	sx_xlock(&km_sx);
	t1 = kt_get(p1, false);
	/* a parent that is not a Mach-O program (sh, chroot, daemon: what a launchd job is started through) keeps its task: the special ports go on to its children as to those of a
	 * Mach-O parent, so the bootstrap port of a domain reaches the Mach-O programs that such a shell starts */
	if (t1 != NULL && t1->special[4] == NULL && p1->p_sysent != &darwin_sysvec)
		t1 = NULL;
	if (t1 != NULL && (t2 = kt_task(p2)) != NULL) {
		/* the child has a new name space, but its memory still holds the names of the parent (libxpc's cached pipe, bootstrap_port ...): on a Mac a stale name is invalid in the child
		 * (the names carry a generation); here the child's first names would be the same numbers as the parent's, so a message to the stale name went to a new port of the
		 * child itself and the child waited for a reply for ever (the hang of the first fork child after a kldload).  The child counts from above everything the parent has used. */
		if (t2->next < t1->next + 0x40)
			t2->next = t1->next + 0x40;
		for (i = 0; i < 8; i++)
			if (t1->special[i] != NULL) { t2->special[i] = t1->special[i]; t1->special[i]->refs++; }
		for (i = 0; i < 3; i++)
			if (t1->reg[i] != NULL) { t2->reg[i] = t1->reg[i]; t1->reg[i]->refs++; }
		t2->dyld_addr = t1->dyld_addr; t2->dyld_size = t1->dyld_size; t2->dyld_final = t1->dyld_final;
		t2->exe_lo = t1->exe_lo; t2->exe_hi = t1->exe_hi; memcpy(t2->uuid, t1->uuid, sizeof(t2->uuid));
		memcpy(t2->uuid, t1->uuid, 16);
		for (i = 0; i < KEXC_N; i++)			/* the exception handlers of the task are inherited, those of single threads are not */
			if (t1->texc[i].port != NULL) { t2->texc[i] = t1->texc[i]; t1->texc[i].port->refs++; }
	}
	sx_xunlock(&km_sx);
}

extern int darwin_exit_dump;

static void
darwin_mach_exit(void *arg __unused, struct proc *p)
{
	struct ktask *t;
	int i;

	darwin_nspace_exit(p);		/* the resolver: what waits for it gets ETIMEDOUT */
	darwin_iopolicy_exit(p);
	darwin_macpol_exit(p);
	iosurface_proc_exit(p);		/* its uses of IOSurfaces go (the memory of a surface that nobody uses any more is freed) */
	if (darwin_debug >= 1 && p->p_sysent == &darwin_sysvec && p->p_xsig == 0)
		printf("darwinator: %s[%d] exited with status %d\n", p->p_comm, p->p_pid, (int)p->p_xexit);
	if (p->p_sysent == &darwin_sysvec && ((darwin_exit_dump != 0 && p->p_xsig == 0 && (int)p->p_xexit == darwin_exit_dump) || p->p_xsig == SIGILL || p->p_xsig == SIGSEGV || p->p_xsig == SIGBUS || p->p_xsig == SIGABRT || p->p_xsig == SIGTRAP)) {
		struct thread *tdp = curthread;

		/* a Darwin process that dies of a signal of a fault: where (the thread that exits is the one that took it) */
		uint64_t w[40];
		int wi;

		{ extern void darwin_wq_dump_deliveries(void); darwin_wq_dump_deliveries(); }
#if defined(__amd64__)
		printf("darwinator: %s[%d] died of signal %d at %#lx (stack %#lx, rax %#lx, fault address %#lx)\n", p->p_comm, p->p_pid, p->p_xsig, (u_long)tdp->td_frame->tf_rip, (u_long)tdp->td_frame->tf_rsp, (u_long)tdp->td_frame->tf_rax, (u_long)tdp->td_frame->tf_addr);
		printf("darwinator:   regs rdi %#lx rsi %#lx rdx %#lx rcx %#lx rbx %#lx rbp %#lx r12 %#lx r13 %#lx r14 %#lx r15 %#lx\n", (u_long)tdp->td_frame->tf_rdi, (u_long)tdp->td_frame->tf_rsi, (u_long)tdp->td_frame->tf_rdx, (u_long)tdp->td_frame->tf_rcx, (u_long)tdp->td_frame->tf_rbx, (u_long)tdp->td_frame->tf_rbp, (u_long)tdp->td_frame->tf_r12, (u_long)tdp->td_frame->tf_r13, (u_long)tdp->td_frame->tf_r14, (u_long)tdp->td_frame->tf_r15);
#else
		printf("darwinator: %s[%d] died of signal %d at %#lx (stack %#lx, x0 %#lx, fault address %#lx)\n", p->p_comm, p->p_pid, p->p_xsig, (u_long)tdp->td_frame->tf_elr, (u_long)tdp->td_frame->tf_sp, (u_long)tdp->td_frame->tf_x[0], (u_long)tdp->td_frame->tf_far);
		printf("darwinator:   regs x1 %#lx x2 %#lx x3 %#lx x4 %#lx x29 %#lx x30 %#lx\n", (u_long)tdp->td_frame->tf_x[1], (u_long)tdp->td_frame->tf_x[2], (u_long)tdp->td_frame->tf_x[3], (u_long)tdp->td_frame->tf_x[4], (u_long)tdp->td_frame->tf_x[29], (u_long)tdp->td_frame->tf_lr);
#endif
		if (tdp == curthread) {			/* the strings that abort_with_reason / os_crash style callers pass in rsi and rdx (reason, message) */
			char sb[2][96];
			uint64_t pv[2] = { PV_A(tdp->td_frame), PV_B(tdp->td_frame) };
			int si;

			for (si = 0; si < 2; si++) {
				memset(sb[si], 0, sizeof(sb[si]));
				if (copyin((void *)(uintptr_t)pv[si], sb[si], sizeof(sb[si]) - 1) != 0)
					(void)copyin((void *)(uintptr_t)pv[si], sb[si], 16);
				for (wi = 0; wi < (int)sizeof(sb[si]); wi++)
					if (sb[si][wi] != 0 && (sb[si][wi] < 32 || sb[si][wi] > 126)) { sb[si][wi] = 0; break; }
			}
			printf("darwinator:   rsi '%s' rdx '%s'\n", sb[0], sb[1]);
		}
		if (tdp == curthread) {			/* the frames (rbp chain): the return addresses of the callers */
			uint64_t fp = TF_FP(tdp->td_frame), pair[2];
			int fi;

			for (fi = 0; fi < 24 && fp != 0 && copyin((void *)fp, pair, sizeof(pair)) == 0; fi++) {
				printf("darwinator:   frame %d: return %#lx\n", fi, (u_long)pair[1]);
				if (pair[0] <= fp) break;
				fp = pair[0];
			}
		}
		if (tdp == curthread) {			/* a few words of the stack: the return addresses show who called */
			uint64_t sw[12];
			int k;

			if (copyin((void *)TF_SP(tdp->td_frame), sw, sizeof(sw)) == 0)
				for (k = 0; k < 12; k++)
					printf("darwinator:   [rsp+%d] %#lx\n", k * 8, (u_long)sw[k]);
		}
		if (copyin((void *)(uintptr_t)TF_SP(tdp->td_frame), w, sizeof(w)) == 0)
			for (wi = 0; wi < 40; wi++)
				if (w[wi] >= 0x7ff800000000ULL && w[wi] < 0x7fff00000000ULL)
					printf("darwinator:   stack[%d] = %#lx\n", wi, (u_long)w[wi]);
	}

	sx_xlock(&km_sx);
	domroot_set(p->p_pid, false);
	if ((t = kt_get(p, false)) != NULL) {
		for (i = 0; i < KE_CNT(t); i++)
			if (KENT(t, i)->used) {
				if (KENT(t, i)->sonce > 0) sonce_destroyed(KENT(t, i)->port, KENT(t, i)->sonce);
				if (KENT(t, i)->recv) { KENT(t, i)->recv = false; receive_gone(KENT(t, i)->port); }
				e_send(KENT(t, i), -KENT(t, i)->send);
				kp_unref(KENT(t, i)->port);
				KENT(t, i)->used = false;
			}
		for (i = 0; i < 8; i++) { kp_unref(t->special[i]); t->special[i] = NULL; }
		for (i = 0; i < 3; i++) { kp_unref(t->reg[i]); t->reg[i] = NULL; }
		for (i = 0; i < KEXC_N; i++) { kp_unref(t->texc[i].port); t->texc[i].port = NULL; }
		for (i = 0; i < KEXC_TH; i++) {
			int j;

			for (j = 0; j < KEXC_N; j++) { kp_unref(t->thexc[i].e[j].port); t->thexc[i].e[j].port = NULL; }
			t->thexc[i].tid = 0;
		}
		t->used = false;
		for (i = 0; i < KC_N; i++)
			if (t->ch[i] != NULL) { free(t->ch[i], M_DARWIN_IPC); t->ch[i] = NULL; }
		t->nch = 0;
		ns_check();
	}
	sx_xunlock(&km_sx);
	darwin_kq_exit(p);
	darwin_necp_exit(p);
	darwin_wq_exit(p);
	darwin_wl_sync_exit(p);
	darwin_pth_exit(p);
}


/* ---- exceptions delivered to the handler ports (task_/thread_set_exception_ports) ----
 * A fault of a thread (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP) with a handler port for its exception type is sent to the port as XNU does (exc.defs, mach_exc.defs):
 * behavior DEFAULT: the thread and task ports and the codes (2401, 2405 with MACH_EXCEPTION_CODES); STATE: codes and registers (2402, 2406); STATE_IDENTITY: all of it
 * (2403, 2407).  The thread's handler is asked first; when it does not answer KERN_SUCCESS the task's.  The thread waits for the reply.  A program that dies of a signal
 * that dumps core sends EXC_CRASH to its handler, code[0] = signal << 24 | exception << 20 | code (as on macOS 26.7.2).  Host handlers, corpses and EXC_RESOURCE /
 * EXC_GUARD do not exist here.
 *
 * The kernel makes a fault reach this code by marking the signals as caught with the sentinel DARWIN_EXC_CATCHER as the handler (darwin_exc_catch: when a handler is
 * registered, at exec, and when the program sets one of these signals back to the default).  darwin_sendsig calls darwin_exc_raise for a fault before the program's own
 * signal handler, as the Mach exception comes before the BSD signal on XNU. */
static void wr64(uint8_t *b, size_t off, uint64_t v) { memcpy(b + off, &v, 8); }
#define	EXC_T_BAD_ACCESS	1
#define	EXC_T_CRASH		10

/* the signals of a fault: the exception type of Mach, 0 for any other */
static int
exc_type_of(int sig)
{
	switch (sig) {
	case SIGSEGV: case SIGBUS: return (EXC_T_BAD_ACCESS);
	case SIGILL: return (2);				/* EXC_BAD_INSTRUCTION */
	case SIGFPE: return (3);				/* EXC_ARITHMETIC */
	case SIGTRAP: return (6);				/* EXC_BREAKPOINT */
	}
	return (0);
}

#ifdef __amd64__
static void
exc_catch_sig(struct sigacts *ps, int sig)
{
	int idx = _SIG_IDX(sig);

	if (ps->ps_sigact[idx] != SIG_DFL)		/* the program has a handler of its own (or ignores it) */
		return;
	ps->ps_sigact[idx] = DARWIN_EXC_CATCHER;
	SIGEMPTYSET(ps->ps_catchmask[idx]);
	SIGDELSET(ps->ps_sigignore, sig);
	SIGADDSET(ps->ps_sigcatch, sig);
	SIGADDSET(ps->ps_siginfo, sig);
	SIGADDSET(ps->ps_signodefer, sig);		/* the signal stays unblocked: no frame is built, nothing restores the mask */
}

void
darwin_exc_catch(struct proc *p)
{
	static const int sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGQUIT, SIGABRT, SIGEMT, SIGSYS };
	struct sigacts *ps = p->p_sigacts;
	size_t i;

	mtx_lock(&ps->ps_mtx);
	for (i = 0; i < nitems(sigs); i++)
		exc_catch_sig(ps, sigs[i]);
	mtx_unlock(&ps->ps_mtx);
}

/* at exec and after sigaction(): the exception ports of a task stay over exec, the caught signals do not */
void
darwin_exc_rearm(struct proc *p)
{
	struct ktask *t;
	bool any = false;
	int i, k;

	sx_slock(&km_sx);
	if ((t = kt_get(p, false)) != NULL) {
		for (i = 1; i < KEXC_N && !any; i++)
			any = t->texc[i].port != NULL;
		for (k = 0; k < KEXC_TH && !any; k++)
			for (i = 1; i < KEXC_N && t->thexc[k].tid != 0 && !any; i++)
				any = t->thexc[k].e[i].port != NULL;
	}
	sx_sunlock(&km_sx);
	if (any)
		darwin_exc_catch(p);
}

/* the port of the thread and of the task, as the task itself names them (a handler in the same task compares them with mach_thread_self()); a reference */
static struct kport *
exc_thread_port(struct ktask *t, struct thread *td)
{
	struct kport *p;
	int i;

	for (i = 0; i < KE_CNT(t); i++) {
		p = KENT(t, i)->used ? KENT(t, i)->port : NULL;
		if (p != NULL && p->kind == KP_THREAD && p->kpid == (pid_t)td->td_tid && p->kp == td->td_proc) {
			p->refs++;
			return (p);
		}
	}
	p = kp_new(KP_THREAD); p->kp = td->td_proc; p->kpid = td->td_tid;
	return (p);
}

static struct kport *
exc_task_port(struct ktask *t, struct thread *td)
{
	struct kent *e = ent_by_name(t, NAME_TASK_SELF);
	struct kport *p;

	if (e != NULL && e->port->kind == KP_TASK) {
		e->port->refs++;
		return (e->port);
	}
	p = kp_new(KP_TASK); p->kp = td->td_proc; p->kpid = td->td_proc->p_pid;
	return (p);
}

/*
 * One exception message to one handler and its reply.  km_sx is held (it is let go while the thread waits); the caller's reference on hp is taken.  Returns the
 * handler's kern_return_t (KERN_SUCCESS: the thread goes on with the registers it has now), or -1 when there is no answer.
 */
static int
exc_send(struct thread *td, struct ktask *t, struct kport *hp, uint32_t behavior, uint32_t flavor, int type, const uint64_t code[2])
{
	struct proc *p = td->td_proc;
	struct kport *rp;
	struct kmsg *m, *r;
	uint32_t *st = NULL, nst = 0, size, off, mode = behavior & ~0x80000000U, i;
	void *buf = NULL;
	uint8_t *d;
	int codes64 = (behavior & 0x80000000U) != 0, id, error = 0, kr = -1;
	bool identity = mode != 2, state = mode != 1;

	if (state) {
		st = malloc(DARWIN_STATE_MAX * 4, M_DARWIN_IPC, M_WAITOK | M_ZERO);
		buf = darwin_state_buf_alloc();
		nst = DARWIN_STATE_MAX;
		if (darwin_state_get(td, flavor, st, &nst, buf) != KERN_SUCCESS) {
			if (darwin_debug >= 1)
				printf("darwinator: %s[%d]: exception %d: no thread state of flavor %u\n", p->p_comm, p->p_pid, type, flavor);
			kp_unref(hp);
			goto out;
		}
	}
	id = (codes64 ? 2404 : 2400) + mode;		/* 2401..2403, 2405..2407 */
	off = identity ? 52 : 24;				/* where the NDR record is */
	size = off + 8 + 4 + 4 + (codes64 ? 16 : 8) + (state ? 8 + nst * 4 : 0);
	m = malloc(sizeof(*m), M_DARWIN_IPC, M_WAITOK | M_ZERO);
	m->data = d = malloc(size, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	m->size = size;
	rp = kp_new(KP_PORT);
	m->reply.port = rp; m->reply.disp = MM_MAKE_SEND_ONCE; rp->refs++;
	wr32(d, 0, MM_MOVE_SEND_ONCE | (MM_MAKE_SEND_ONCE << 8) | (identity ? MACH_MSGH_BITS_COMPLEX : 0));
	wr32(d, 4, size); wr32(d, 20, id);
	if (identity) {
		wr32(d, 24, 2);
		m->carry[0].port = exc_thread_port(t, td); m->carry[0].disp = MM_MOVE_SEND; m->carry[0].nameoff = 28;
		m->carry[1].port = exc_task_port(t, td); m->carry[1].disp = MM_MOVE_SEND; m->carry[1].nameoff = 40;
		m->ncarry = 2;
		d[28 + 10] = d[40 + 10] = MM_MOVE_SEND;
	}
	wr32(d, off + 4, 1);					/* NDR: little endian */
	off += 8;
	wr32(d, off, (uint32_t)type); wr32(d, off + 4, 2);
	off += 8;
	if (codes64) { wr64(d, off, code[0]); wr64(d, off + 8, code[1]); off += 16; }
	else { wr32(d, off, (uint32_t)code[0]); wr32(d, off + 4, (uint32_t)code[1]); off += 8; }
	if (state) {
		wr32(d, off, flavor); wr32(d, off + 4, nst);
		memcpy(d + off + 8, st, nst * 4);
	}
	if (darwin_debug >= 1)
		printf("darwinator: %s[%d]: exception %d code %#jx %#jx to the handler port %p (id %d, %u bytes)\n", p->p_comm, p->p_pid, type, (uintmax_t)code[0], (uintmax_t)code[1], hp, id, size);
	MQ_ENQ(&hp->q, m);
	hp->qn++; kq_post(hp);
	wakeup(hp);
	if (hp->set != NULL) wakeup(hp->set);
	for (i = 0; i < NXSET; i++) if (hp->xset[i] != NULL) wakeup(hp->xset[i]);
	/* the reply comes to the send-once right of the message.  The wait ends with it, with the death of the port, or when the program is killed */
	rp->waiters++;
	while (TAILQ_EMPTY(&rp->q) && !rp->dead && !hp->dead && (p->p_flag & (P_WKILLED | P_WEXIT)) == 0 && !SIGISMEMBER(p->p_siglist, SIGKILL) &&
	    !SIGISMEMBER(td->td_siglist, SIGKILL)) {
		error = sx_sleep(rp, &km_sx, 0, "machexc", hz);
		(void)error;
		if (P_SHOULDSTOP(p) || (p->p_flag & P_SINGLE_EXIT) != 0) {	/* another thread forks, execs or ends the process */
			sx_xunlock(&km_sx);
			PROC_LOCK(p);
			error = thread_suspend_check(1);
			PROC_UNLOCK(p);
			sx_xlock(&km_sx);
			if (error != 0)
				break;
		}
	}
	rp->waiters--;
	if ((r = TAILQ_FIRST(&rp->q)) != NULL) {
		TAILQ_REMOVE(&rp->q, r, link); rp->qn--;
		d = r->data;
		if (r->size >= 36 && rd32(d, 20) == (uint32_t)(id + 100)) {
			kr = (int)rd32(d, 32);
			if (kr == KERN_SUCCESS && state) {
				if (r->size >= 44 && rd32(d, 40) <= DARWIN_STATE_MAX && r->size >= 44 + rd32(d, 40) * 4) {
					uint32_t nf = rd32(d, 36), nc = rd32(d, 40);

					memcpy(st, d + 44, nc * 4);
					if (darwin_state_set(td, nf, st, nc, buf) != KERN_SUCCESS)
						kr = -1;
				} else
					kr = -1;
			}
		}
		if (darwin_debug >= 1)
			printf("darwinator: %s[%d]: exception reply id %u, answer %d\n", p->p_comm, p->p_pid, rd32(d, 20), kr);
		kmsg_free(r);
	}
	kp_unref(rp);
	kp_unref(hp);
out:
	if (buf != NULL)
		darwin_state_buf_free(buf);
	free(st, M_DARWIN_IPC);
	return (kr);
}

/* the handlers of an exception type: the thread's, then the task's.  0: one of them took it */
static int
exc_deliver(struct thread *td, int type, const uint64_t code[2])
{
	struct ktask *t;
	struct kexc *e;
	int level, i, res = 1;

	sx_xlock(&km_sx);
	for (level = 0; level < 2 && res != 0; level++) {
		if ((t = kt_get(td->td_proc, false)) == NULL)
			break;
		e = NULL;
		if (level == 0) {
			for (i = 0; i < KEXC_TH; i++)
				if (t->thexc[i].tid == td->td_tid) { e = &t->thexc[i].e[type]; break; }
		} else
			e = &t->texc[type];
		if (e == NULL || e->port == NULL || e->port->dead)
			continue;
		e->port->refs++;
		if (exc_send(td, t, e->port, e->behavior, (uint32_t)e->flavor, type, code) == KERN_SUCCESS)
			res = 0;
	}
	sx_xunlock(&km_sx);
	return (res);
}

/* the exception of a fault (ksi_trapno != 0) and its codes; 0 when the signal is no fault */
static int
exc_of(const ksiginfo_t *ksi, uint64_t code[2])
{
	int type = exc_type_of(ksi->ksi_signo);

	code[0] = code[1] = 0;
	if (ksi->ksi_trapno == 0 || type == 0)
		return (0);
	if (ksi->ksi_trapno == T_PROTFLT)
		code[0] = 13;					/* EXC_I386_GPFLT */
	else if (type == EXC_T_BAD_ACCESS) {
		/* the code of vm_fault as Mach names it: a fault at a mapped address is a protection failure (FreeBSD's signal codes do not tell) */
		vm_map_t map = &curproc->p_vmspace->vm_map;
		vm_map_entry_t entry;

		vm_map_lock_read(map);
		code[0] = vm_map_lookup_entry(map, (vm_offset_t)ksi->ksi_addr, &entry) ? 2 /* KERN_PROTECTION_FAILURE */ : 1 /* KERN_INVALID_ADDRESS */;
		vm_map_unlock_read(map);
		code[1] = (uint64_t)(uintptr_t)ksi->ksi_addr;
	} else if (ksi->ksi_trapno == T_TRCTRAP)
		code[0] = 1;					/* EXC_I386_SGL */
	else
		code[0] = ksi->ksi_signo == SIGTRAP ? 2 /* EXC_I386_BPT */ : 1 /* EXC_I386_INVOP, EXC_I386_DIV */;
	return (type);
}

/* 0: a handler port took the fault (the registers of the thread are as it left them), 1: none did */
int
darwin_exc_raise(struct thread *td, ksiginfo_t *ksi)
{
	uint64_t code[2];
	int type = exc_of(ksi, code);

	return (type == 0 ? 1 : exc_deliver(td, type, code));
}

/* the program is about to die of this signal: EXC_CRASH for the signals that dump core (XNU: proc_prepareexit) */
void
darwin_exc_crash(struct thread *td, ksiginfo_t *ksi)
{
	uint64_t code[2], crash[2];
	int sig = ksi->ksi_signo, type;

	if (sig != SIGQUIT && sig != SIGILL && sig != SIGTRAP && sig != SIGABRT && sig != SIGEMT && sig != SIGFPE && sig != SIGBUS && sig != SIGSEGV && sig != SIGSYS)
		return;
	type = exc_of(ksi, code);
	/* the numbers of the signals are the same on both systems */
	crash[0] = (uint64_t)(sig & 0xff) << 24 | (uint64_t)(type & 0xf) << 20 | (code[0] & 0xfffff);
	crash[1] = type != 0 ? code[1] : 0;
	(void)exc_deliver(td, EXC_T_CRASH, crash);
}
#else	/* the delivery is written for the registers of amd64 (the signal frame of arm64 has no sentinel catcher): the faults stay signals */
void darwin_exc_catch(struct proc *p __unused) { }
void darwin_exc_rearm(struct proc *p __unused) { }
int darwin_exc_raise(struct thread *td __unused, ksiginfo_t *ksi __unused) { return (1); }
void darwin_exc_crash(struct thread *td __unused, ksiginfo_t *ksi __unused) { }
#endif

static eventhandler_tag fork_tag, exit_tag;

void
darwin_mach_init(void)
{
	(void)kqueue_del_filteropts(EVFILT_MACHPORT_SLOT);
	if (kqueue_add_filteropts(EVFILT_MACHPORT_SLOT, &mp_filterops) != 0)
		printf("darwinator: EVFILT_MACHPORT is not available\n");
	fork_tag = EVENTHANDLER_REGISTER(process_fork, darwin_mach_fork, NULL, EVENTHANDLER_PRI_ANY);
	exit_tag = EVENTHANDLER_REGISTER(process_exit, darwin_mach_exit, NULL, EVENTHANDLER_PRI_ANY);
	io_suspend_tag = EVENTHANDLER_REGISTER(power_suspend_early, io_power_suspend, NULL, EVENTHANDLER_PRI_ANY);
	io_resume_tag = EVENTHANDLER_REGISTER(power_resume, io_power_resume, NULL, EVENTHANDLER_PRI_ANY);
}

void
darwin_mach_fini(void)
{
	int i;

	(void)kqueue_del_filteropts(EVFILT_MACHPORT_SLOT);
	EVENTHANDLER_DEREGISTER(process_fork, fork_tag);
	EVENTHANDLER_DEREGISTER(process_exit, exit_tag);
	EVENTHANDLER_DEREGISTER(power_suspend_early, io_suspend_tag);
	EVENTHANDLER_DEREGISTER(power_resume, io_resume_tag);
	sx_xlock(&km_sx);
	for (i = 0; i < HOST_SPECIAL_MAX; i++) {	/* the host special ports still hold their references */
		kp_unref(host_ports[i]);
		host_ports[i] = NULL;
	}
	sx_xunlock(&km_sx);
	for (;;) {		/* the timers that are armed still: their callouts would fire into code that is gone */
		struct kport *tp;

		mtx_lock(&timers_mtx);
		tp = LIST_FIRST(&timers);
		if (tp != NULL) { LIST_REMOVE(tp, tlink); tp->intimers = false; }
		mtx_unlock(&timers_mtx);
		if (tp == NULL)
			break;
		taskqueue_drain_timeout(taskqueue_thread, tp->timer);		/* cancels the callout and waits for a task that runs (the port itself is not freed: it may still be in a table) */
	}
	for (i = 0; i < KT_N; i++)
		if (kt_tab[i] != NULL) { free(kt_tab[i], M_DARWIN_IPC); kt_tab[i] = NULL; }
	ior_reset();				/* the I/O Kit registry */
}

/* _kernelrpc_mach_port_request_notification_trap (77): (task, name, variant, sync, notify, notifyPoly, *previous): the same as the MIG routine 3213 (the port-destroyed, dead-name and no-senders variants), with the notify port given by name */
static int
darwin_port_request_notification_trap(struct thread *td, struct darwin_args *uap)
{
	struct ktask *t;
	struct kent *e, *ne;
	uint32_t variant = (uint32_t)uap->a[2];
	int kr = KERN_SUCCESS;
	uint32_t prev = 0;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) == NULL || (e = ent_by_name(t, (uint32_t)uap->a[1])) == NULL) {
		sx_xunlock(&km_sx);
		return (kr_ret(td, KERN_INVALID_NAME));
	}
	ne = ent_by_name(t, (uint32_t)uap->a[4]);
	if (ne != NULL) {
		if (variant == 70 && e->port->ns_port == NULL && !e->port->dead) {
			e->port->ns_port = ne->port; ne->port->refs++;
			e->port->ns_sync = (uint32_t)uap->a[3];
			ns_mark(e->port);
			ns_check();
		}
		if (variant == 69 && e->recv && e->port->pd_port == NULL) {
			e->port->pd_port = ne->port; ne->port->refs++;
		}
		if (variant == 72) {
			struct kport *tp = e->port;

			if (tp->dead && !e->recv)
				notify_dead_name(ne->port, e->name);
			else if (tp->dn_port == NULL) {
				tp->dn_port = ne->port; ne->port->refs++;
				tp->dn_name = e->name;
			}
		}
	}
	sx_xunlock(&km_sx);
	if (uap->a[6] != 0 && copyout(&prev, (void *)uap->a[6], 4) != 0)
		kr = KERN_INVALID_ADDRESS;
	return (kr_ret(td, kr));
}

/* work_interval_ctl(operation, work_interval_id, arg, len) (499): the work intervals of the scheduler (the window server makes one for its rendering).  CREATE (1) and CREATE2 (2) give an id and a port (the
 * parameters are {uint64 id, uint32 port, uint32 flags}); the other operations (join, leave, notify, destroy) succeed: there is no deadline scheduling here */
int
darwin_work_interval_ctl(struct thread *td, struct darwin_args *uap)
{
	static uint64_t next_id = 1;
	uint32_t op = (uint32_t)uap->a[0];

	td->td_retval[0] = 0;
	if (op == 1 || op == 2) {
		struct ktask *t;
		struct kport *wp;
		struct kent *e;
		uint8_t params[16];
		uint32_t name = 0;
		int error;

		if (uap->a[2] == 0 || uap->a[3] < sizeof(params))
			return (EINVAL);
		sx_xlock(&km_sx);
		if ((t = kt_task(td->td_proc)) != NULL) {
			wp = kp_new(KP_PORT);
			e = ent_add(t, wp, MM_MOVE_SEND);
			wp->refs--;
			if (e != NULL) name = e->name; else kp_unref(wp);
		}
		sx_xunlock(&km_sx);
		memset(params, 0, sizeof(params));
		next_id++;
		memcpy(params, &next_id, 8);
		memcpy(params + 8, &name, 4);
		error = copyout(params, (void *)uap->a[2], sizeof(params));
		if (darwin_debug >= 1)
			printf("darwinator: %s[%d]: work interval %lu made (port %#x)\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)next_id, name);
		return (error);
	}
	return (0);
}

/* _kernelrpc_mach_port_get_attributes_trap (40): (task, name, flavor, *info, *count), the same answers as the MIG routine 3217 (limits, receive status, dnrequests size) */
static int
darwin_port_get_attributes_trap(struct thread *td, struct darwin_args *uap)
{
	struct ktask *t;
	struct kent *e;
	uint32_t flavor = (uint32_t)uap->a[2], out[10], n = 0, cnt;
	int kr = KERN_SUCCESS;

	memset(out, 0, sizeof(out));
	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) == NULL || (e = ent_by_name(t, (uint32_t)uap->a[1])) == NULL)
		kr = KERN_INVALID_NAME;
	else if ((n = port_attributes(e->port, flavor, out)) == 0)
		kr = KERN_INVALID_ARGUMENT;
	sx_xunlock(&km_sx);
	if (kr == KERN_SUCCESS) {
		if (copyin((void *)uap->a[4], &cnt, 4) != 0 || cnt < n)
			return (kr_ret(td, KERN_INVALID_ARGUMENT));
		if (copyout(out, (void *)uap->a[3], n * 4) != 0 || copyout(&n, (void *)uap->a[4], 4) != 0)
			kr = KERN_INVALID_ADDRESS;
	}
	return (kr_ret(td, kr));
}

/* task_name_for_pid (44) and task_for_pid (45)(target, pid, *task): a send right to the task port of the process (the task itself for the own pid); pid_for_task (46)(task, *pid) */
static int
darwin_task_for_pid_trap(struct thread *td, struct darwin_args *uap)
{
	struct ktask *t;
	struct proc *tp;
	struct kport *tport;
	struct kent *e;
	uint32_t name = 0;
	pid_t pid = (pid_t)uap->a[1];
	int kr = KERN_SUCCESS;

	if (pid == td->td_proc->p_pid) {
		name = NAME_TASK_SELF;
	} else {
		if ((tp = pfind(pid)) == NULL)
			return (kr_ret(td, 5 /* KERN_FAILURE */));
		PROC_UNLOCK(tp);
		sx_xlock(&km_sx);
		if ((t = kt_task(td->td_proc)) == NULL) kr = KERN_NO_SPACE;
		else {
			tport = kp_new(KP_TASK); tport->kp = tp; tport->kpid = pid;
			e = ent_add(t, tport, MM_MAKE_SEND);
			tport->refs--;
			if (e != NULL) name = e->name; else { kp_unref(tport); kr = KERN_NO_SPACE; }
		}
		sx_xunlock(&km_sx);
	}
	if (kr == KERN_SUCCESS && copyout(&name, (void *)uap->a[2], 4) != 0)
		kr = KERN_INVALID_ADDRESS;
	return (kr_ret(td, kr));
}

/* thread_switch (61)(thread, option, time): a yield (option 0), or a pause of at most the given milliseconds (depress 1, wait 2): the spin loops of the system libraries back off with it (Network.framework's locks) */
static int
darwin_thread_switch_trap(struct thread *td, struct darwin_args *uap)
{
	uint32_t option = (uint32_t)uap->a[1], ms = (uint32_t)uap->a[2];

	if (option == 0 || ms == 0)
		kern_yield(PRI_USER);
	else
		pause_sbt("thsw", MIN(ms, 10) * SBT_1MS, 0, C_HARDCLOCK);
	return (kr_ret(td, KERN_SUCCESS));
}

/* pid_for_task (46)(task, *pid): the pid of the process that a task port names (the own task, or a task port from task_for_pid or one received in a message) */
static int
darwin_pid_for_task_trap(struct thread *td, struct darwin_args *uap)
{
	struct ktask *t;
	struct kent *e;
	pid_t pid = -1;
	int kr = KERN_SUCCESS;

	sx_xlock(&km_sx);
	if ((t = kt_task(td->td_proc)) == NULL || (e = ent_by_name(t, (uint32_t)uap->a[0])) == NULL)
		kr = KERN_INVALID_NAME;
	else if (e->port->kind != KP_TASK)
		kr = KERN_INVALID_ARGUMENT;
	else
		pid = e->port->kpid;
	sx_xunlock(&km_sx);
	if (kr == KERN_SUCCESS && copyout(&pid, (void *)uap->a[1], 4) != 0)
		kr = KERN_INVALID_ADDRESS;
	return (kr_ret(td, kr));
}

static const struct {
	int		num, nargs;
	sy_call_t	*fn;
	const char	*name;
} darwin_ipc[] = {
#define	E(num, nargs, fn, name)	{ DARWIN_MACH_BASE + (num), (nargs), (sy_call_t *)(fn), (name) }
	E(11, 4, darwin_vm_purgable_control,	"_kernelrpc_mach_vm_purgable_control_trap"),
	E(16, 3, darwin_port_allocate,		"_kernelrpc_mach_port_allocate_trap"),
	E(18, 2, darwin_port_deallocate,	"_kernelrpc_mach_port_deallocate_trap"),
	E(19, 4, darwin_port_mod_refs,		"_kernelrpc_mach_port_mod_refs_trap"),
	E(20, 3, darwin_port_move_member,	"_kernelrpc_mach_port_move_member_trap"),
	E(22, 3, darwin_port_move_member,	"_kernelrpc_mach_port_insert_member_trap"),
	E(23, 3, darwin_port_extract_member,	"_kernelrpc_mach_port_extract_member_trap"),
	E(40, 5, darwin_port_get_attributes_trap,	"_kernelrpc_mach_port_get_attributes_trap"),
	E(41, 4, darwin_port_guard,		"_kernelrpc_mach_port_guard_trap"),
	E(42, 3, darwin_port_unguard,		"_kernelrpc_mach_port_unguard_trap"),
	E(43, 3, darwin_generate_activity_id,	"mach_generate_activity_id"),
	E(44, 3, darwin_task_for_pid_trap,	"task_name_for_pid"),
	E(45, 3, darwin_task_for_pid_trap,	"task_for_pid"),
	E(46, 2, darwin_pid_for_task_trap,	"pid_for_task"),
	E(35, 2, darwin_sem_signal_thread,	"semaphore_signal_thread_trap"),
	E(59, 1, darwin_swtch_trap,		"swtch_pri"),
	E(60, 0, darwin_swtch_trap,		"swtch"),
	E(61, 3, darwin_thread_switch_trap,	"thread_switch"),
	E(62, 5, darwin_clock_sleep_trap,	"clock_sleep_trap"),
	E(72, 4, darwin_voucher_extract_trap,	"mach_voucher_extract_attr_recipe_trap"),
	E(76, 3, darwin_port_type_trap,		"_kernelrpc_mach_port_type_trap"),
	E(77, 7, darwin_port_request_notification_trap,	"_kernelrpc_mach_port_request_notification_trap"),
	E(91, 0, darwin_mk_timer_create,	"mk_timer_create_trap"),
	E(92, 1, darwin_mk_timer_destroy,	"mk_timer_destroy_trap"),
	E(93, 2, darwin_mk_timer_arm,		"mk_timer_arm_trap"),
	E(94, 2, darwin_mk_timer_cancel,	"mk_timer_cancel_trap"),
	E(95, 4, darwin_mk_timer_arm_leeway,	"mk_timer_arm_leeway_trap"),
	E(21, 4, darwin_port_insert_right,	"_kernelrpc_mach_port_insert_right_trap"),
	E(33, 1, darwin_sem_signal,		"semaphore_signal_trap"),
	E(34, 1, darwin_sem_signal_all,		"semaphore_signal_all_trap"),
	E(36, 1, darwin_sem_wait,		"semaphore_wait_trap"),
	E(37, 2, darwin_sem_wait_signal,	"semaphore_wait_signal_trap"),
	E(38, 3, darwin_sem_timedwait,		"semaphore_timedwait_trap"),
	E(39, 4, darwin_sem_timedwait_signal,	"semaphore_timedwait_signal_trap"),
	E(24, 4, darwin_port_construct,		"_kernelrpc_mach_port_construct_trap"),
	E(25, 4, darwin_port_destruct,		"_kernelrpc_mach_port_destruct_trap"),
	E(26, 0, darwin_mach_reply_port,	"mach_reply_port"),
	E(27, 0, darwin_self_thread,		"thread_self_trap"),
	E(28, 0, darwin_self_task,		"task_self_trap"),
	E(29, 0, darwin_self_host,		"host_self_trap"),
	E(31, 7, darwin_mach_msg,		"mach_msg_trap"),
	E(47, 8, darwin_mach_msg2,		"mach_msg2_trap"),
	E(100, 8, darwin_iokit_user_client_trap,	"iokit_user_client_trap"),
	E(50, 0, darwin_thread_special_reply_port, "thread_get_special_reply_port"),
	E(70, 4, darwin_host_create_voucher,	"host_create_mach_voucher_trap"),
	E(32, 9, darwin_mach_msg,		"mach_msg_overwrite_trap"),
#undef E
};

void
darwin_ipc_syscalls_init(void)
{
	u_int i;

	for (i = 0; i < nitems(darwin_ipc); i++) {
		int n = darwin_ipc[i].num;

		darwin_sysent[n] = (struct sysent){ .sy_narg = darwin_ipc[i].nargs, .sy_call = darwin_ipc[i].fn, .sy_auevent = AUE_NULL, .sy_thrcnt = SY_THR_STATIC };
		darwin_syscallnames[n] = darwin_ipc[i].name;
	}
}
