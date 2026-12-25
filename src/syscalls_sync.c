/*
 * psynch (what libpthread of Darwin sleeps on: mutexes, condition variables, read-write locks), the workqueue calls, and the Mach traps
 * that a program makes without Mach IPC (virtual memory, port names, the time base, waiting until a time).
 *
 * psynch here is a simplification of xnu's kernel side.  A mutex address of a process has a counter of waiters and a counter of wake tokens: a drop
 * before the wait must not be lost.  The generation numbers of a mutex are not interpreted: the value that comes back from psynch_mutexwait is the
 * generation that was passed in.
 * A condition variable follows the words of Darwin's libpthread.  It counts a waiter in L, drops the mutex in user space and then enters
 * psynch_cvwait with its own L; psynch_cvsignal / psynch_cvbroad carry the L of their moment.  So a wake is only for waiters whose L is not higher
 * than that: a wake that finds its waiter still on the way is kept for it (xnu's "prepost"; forgetting it left RenderBox waiting forever for an
 * image that was ready), and a thread that waits after its own broadcast cannot take it.  A woken waiter returns one step (PTH_CV_INC), which
 * libpthread adds to S; without it S never moved, every broadcast counted all waiters there had ever been, and the next waits returned at once
 * (the barrier of Swift's test suite, 2026-12-25).
 * Mach IPC is here only inside one process (see below): no ports shared between processes, so no bootstrap server and no services.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/time.h>
#include <bsm/audit_kevents.h>

#include "darwinator.h"
#include "darwin_abi.h"

/* ---- psynch ---- */

#define	PTH_CV_INC	0x100	/* one waiter in the L, S and U words of a condition variable (libpthread's PTHRW_INC; the low byte holds bits) */
#define	PS_SIGNALS	16	/* signals kept per condition variable for waiters on their way */

struct ps_cvw {				/* a thread asleep in psynch_cvwait */
	TAILQ_ENTRY(ps_cvw) link;
	uint32_t	seq;		/* its L */
	bool		woken;
};

struct ps_ent {
	struct proc	*p;
	pid_t		pid;
	uint64_t	addr;
	int		waiters, tokens;	/* tokens: wakes kept for waiters not in the kernel yet, for the trace and the eviction */
	uint64_t	next, served;		/* tickets: a waiter takes `next` and sleeps until its ticket is below `served`; a release moves `served` */
	int		cancelled;		/* tickets below next and not served whose waiter left (timeout, signal): the next release serves past them */
	bool		used;
	/* condition variable */
	TAILQ_HEAD(, ps_cvw) cvq;	/* the sleepers, in order of arrival */
	uint32_t	bl;		/* L of the last broadcast that left waiters on their way */
	int		bn;		/* how many of them have not arrived */
	int		nsig;		/* signals kept, each with the L it was sent at */
	uint32_t	sig[PS_SIGNALS];
};
#define	PS_N	512
SYSCTL_DECL(_kern_darwinator);
static int darwin_ps_trace;
SYSCTL_INT(_kern_darwinator, OID_AUTO, ps_trace, CTLFLAG_RW, &darwin_ps_trace, 0, "log psynch condition variable calls: 1 every call (address, generations, waiters, kept wakes), 2 only signals that name a thread");
#define	PS_TRACE(what, td, e, a1, a2) do { if (darwin_ps_trace == 1) printf("darwinator: %s[%d] tid %d: %s %#lx gen %#lx %#lx: waiters %d tokens %d\n", (td)->td_proc->p_comm, (td)->td_proc->p_pid, (td)->td_tid, what, (u_long)uap->a[0], (u_long)(a1), (u_long)(a2), (e) ? (e)->waiters : -1, (e) ? (e)->tokens : -1); } while (0)
static struct ps_ent ps_tab[PS_N];
static struct sx ps_sx;
/* sysctl kern.darwinator.ps_dump=PID: the psynch entries of a process (address, waiters, tickets) in the kernel log, for a program that hangs in psynch */
static int
ps_dump_sysctl(SYSCTL_HANDLER_ARGS)
{
	int pid = 0, error, i;

	error = sysctl_handle_int(oidp, &pid, 0, req);
	if (error != 0 || req->newptr == NULL || pid <= 0)
		return (error);
	sx_xlock(&ps_sx);
	for (i = 0; i < PS_N; i++)
		if (ps_tab[i].used && ps_tab[i].pid == pid)
			printf("darwinator: psynch pid %d %#lx: waiters %d tokens %d next %ju served %ju cancelled %d\n", pid, (u_long)ps_tab[i].addr, ps_tab[i].waiters, ps_tab[i].tokens, (uintmax_t)ps_tab[i].next, (uintmax_t)ps_tab[i].served, ps_tab[i].cancelled);
	sx_xunlock(&ps_sx);
	return (0);
}
SYSCTL_PROC(_kern_darwinator, OID_AUTO, ps_dump, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0, ps_dump_sysctl, "I", "write a pid: its psynch entries go to the kernel log");
SX_SYSINIT(darwin_ps, &ps_sx, "darwin psynch");

static struct ps_ent *
ps_find(struct proc *p, uint64_t addr, bool create)
{
	int i, free_i = -1, evict = -1;

	for (i = 0; i < PS_N; i++) {
		struct ps_ent *e = &ps_tab[i];

		if (e->used && e->p == p && e->pid == p->p_pid && e->addr == addr)
			return (e);
		if (!e->used && free_i < 0)
			free_i = i;
		else if (e->used && e->waiters == 0 && evict < 0 && (e->tokens == 0 || e->pid != p->p_pid))
			evict = i;
	}
	if (!create)
		return (NULL);
	i = free_i >= 0 ? free_i : evict;
	if (i < 0)
		return (NULL);
	ps_tab[i] = (struct ps_ent){ .p = p, .pid = p->p_pid, .addr = addr, .used = true };	/* next = served = 0 */
	TAILQ_INIT(&ps_tab[i].cvq);
	return (&ps_tab[i]);
}

/*
 * Waiting is by ticket, in order of arrival: a release serves the waiters that are there (and keeps wakes for waiters on their way), and a thread that
 * comes back to wait takes a new ticket behind them.  With a plain count of wake tokens the thread that had just broadcast and went to wait itself took
 * the wakes meant for the waiter already asleep (the wakeup had not run it yet): SwiftUI's main thread consumed both wakes of its own broadcast in
 * MovableLockLock, the render thread slept on in MovableLockSyncMain, and the app's main thread waited for it forever (2026-11-28, kern.darwinator.ps_trace).
 */
static void
ps_tidy(struct ps_ent *e)
{
	if (e->waiters == 0 && e->served < e->next) {		/* every ticket still unserved belongs to a waiter that left */
		e->served = e->next; e->cancelled = 0;
	}
	e->tokens = (e->served > e->next ? (int)(e->served - e->next) : 0) + e->bn + e->nsig;
	if (e->waiters == 0 && e->tokens == 0)
		e->used = false;
}

/* sleeps until its ticket is served; timeout in ticks, 0 = none */
static int
ps_wait(struct ps_ent *e, int timo)
{
	int error = 0;
	uint64_t t = e->next++;

	e->waiters++;
	while (t >= e->served && error == 0)
		error = sx_sleep(e, &ps_sx, PCATCH, "psynch", timo);
	e->waiters--;
	if (t < e->served)		/* served, even if the sleep also timed out: the wake is taken, not lost */
		error = 0;
	else if (t == e->next - 1 && e->served <= t)
		e->next--;		/* the last ticket: given back */
	else
		e->cancelled++;
	if (error == EWOULDBLOCK)
		error = ETIMEDOUT;
	else if (error == ERESTART)
		error = EINTR;
	ps_tidy(e);
	return (error);
}

/* the waiters in the kernel that are not served yet */
static int
ps_unserved(struct ps_ent *e)
{
	int64_t u = (int64_t)(e->next - e->served) - e->cancelled;

	return (u > 0 ? (int)u : 0);
}

#define	PS_MAX_TOKENS	64		/* wakes kept for waiters that have not come yet (a bound: a word read wrong cannot pile them up) */

static void
ps_release(struct ps_ent *e, int n, bool remember)
{
	int u = ps_unserved(e);

	if (!remember && n > u)
		n = u;
	if (remember && n - u + e->tokens > PS_MAX_TOKENS)		/* the wakes kept beyond the waiters there are bounded */
		n = MAX(u, PS_MAX_TOKENS - e->tokens + u);
	if (n > 0) {
		if (e->served < e->next)			/* the tickets of waiters that left are passed over, not counted as served wakes */
			e->served += e->cancelled;
		e->cancelled = 0;
		e->served += n;
		wakeup(e);					/* each sleeper looks at its own ticket */
	}
	ps_tidy(e);
}

/* was a waiter with this L counted before the wake sent at `limit`?  The words wrap */
static bool
ps_covers(uint32_t limit, uint32_t seq)
{
	return ((int32_t)((seq & ~0xffu) - (limit & ~0xffu)) <= 0);
}

/* wakes up to n sleepers counted before `limit`, the longest asleep first; returns how many */
static int
ps_cv_wake(struct ps_ent *e, uint32_t limit, int n)
{
	struct ps_cvw *w;
	int woken = 0;

	TAILQ_FOREACH(w, &e->cvq, link) {
		if (woken >= n)
			break;
		if (!w->woken && ps_covers(limit, w->seq)) {
			w->woken = true;
			wakeup(w);
			woken++;
		}
	}
	return (woken);
}

static void
ps_cv_keep(struct ps_ent *e, uint32_t limit)
{
	if (e->nsig == PS_SIGNALS)		/* the oldest goes */
		memmove(&e->sig[0], &e->sig[1], --e->nsig * sizeof(e->sig[0]));
	e->sig[e->nsig++] = limit;
}

/* a waiter that arrives: is there a wake for it already? */
static bool
ps_cv_take(struct ps_ent *e, uint32_t seq)
{
	int i;

	if (e->bn > 0 && ps_covers(e->bl, seq)) {
		e->bn--;
		return (true);
	}
	for (i = 0; i < e->nsig; i++)
		if (ps_covers(e->sig[i], seq)) {
			memmove(&e->sig[i], &e->sig[i + 1], (--e->nsig - i) * sizeof(e->sig[0]));
			return (true);
		}
	return (false);
}

static int
ps_timo(int64_t sec, int64_t nsec)
{
	int64_t t;

	if (sec == 0 && nsec == 0)
		return (0);
	t = sec * hz + nsec / (1000000000 / hz);
	return (t < 1 ? 1 : t > INT_MAX ? INT_MAX : (int)t);
}

static int
darwin_psynch_mutexwait(struct thread *td, struct darwin_args *uap)
{
	struct ps_ent *e;
	int error;

	sx_xlock(&ps_sx);
	e = ps_find(td->td_proc, uap->a[0], true);
	error = e == NULL ? ENOMEM : ps_wait(e, 0);
	sx_xunlock(&ps_sx);
	td->td_retval[0] = (uint32_t)uap->a[1];
	return (error);
}

static int
darwin_psynch_mutexdrop(struct thread *td, struct darwin_args *uap)
{
	struct ps_ent *e;

	sx_xlock(&ps_sx);
	e = ps_find(td->td_proc, uap->a[0], true);
	if (e != NULL)
		ps_release(e, 1, true);
	sx_xunlock(&ps_sx);
	td->td_retval[0] = 0;
	return (e == NULL ? ENOMEM : 0);
}

static int
darwin_psynch_cvwait(struct thread *td, struct darwin_args *uap)
{
	struct ps_ent *cv, *mx;
	struct ps_cvw *w;
	int error = 0, timo;

	w = malloc(sizeof(*w), M_TEMP, M_WAITOK | M_ZERO);
	w->seq = (uint32_t)uap->a[1];
	timo = ps_timo((int64_t)uap->a[6], (int64_t)uap->a[7]);
	sx_xlock(&ps_sx);
	cv = ps_find(td->td_proc, uap->a[0], true);
	if (cv == NULL) {
		sx_xunlock(&ps_sx);
		free(w, M_TEMP);
		return (ENOMEM);
	}
	cv->waiters++;			/* the entry stays while the mutex is looked up */
	if (uap->a[3] != 0 && (mx = ps_find(td->td_proc, uap->a[3], true)) != NULL)
		ps_release(mx, 1, true);		/* the mutex is dropped and the wait begins under one lock */
	PS_TRACE("cvwait", td, cv, uap->a[1], uap->a[2]);
	if (!ps_cv_take(cv, w->seq)) {
		TAILQ_INSERT_TAIL(&cv->cvq, w, link);
		while (!w->woken && error == 0)
			error = sx_sleep(w, &ps_sx, PCATCH, "psynch", timo);
		TAILQ_REMOVE(&cv->cvq, w, link);
		if (w->woken)		/* a wake that came with a timeout or a signal is taken, not lost */
			error = 0;
	}
	cv->waiters--;
	PS_TRACE(error ? "cvwait error" : "cvwait woken", td, cv, error, 0);
	ps_tidy(cv);
	sx_xunlock(&ps_sx);
	free(w, M_TEMP);
	if (error == EWOULDBLOCK)
		error = ETIMEDOUT;
	else if (error == ERESTART)
		error = EINTR;
	td->td_retval[0] = error == 0 ? PTH_CV_INC : 0;	/* a wait that ends with an error is counted by libpthread itself */
	return (error);
}

static int
darwin_psynch_cvsignal(struct thread *td, struct darwin_args *uap)
{
	struct ps_ent *cv;
	uint32_t lgen = (uint32_t)uap->a[1];

	sx_xlock(&ps_sx);
	if ((cv = ps_find(td->td_proc, uap->a[0], true)) != NULL) {
		if ((uint32_t)uap->a[3] != 0) {
			/* psynch_cvsignal(cv, cvlsgen, cvugen, thread_port, mutex, mugen, tid, flags): a thread port names the one waiter to wake (pthread_cond_signal_thread_np).
			 * Waiters are not told apart here, so every waiter in the kernel is woken (the others see a spurious wakeup, which a condition variable allows) and one
			 * wake is kept if the named thread is not in the kernel yet.  One token to whoever came first left SwiftUI's MovableLock deadlocked: its render thread
			 * (MovableLockSyncMain) signals the main thread by name, another waiter of the same condition took the wake, the main thread slept on in MovableLockLock. */
			ps_cv_wake(cv, lgen, INT_MAX);
			ps_cv_keep(cv, lgen);
		} else if (ps_cv_wake(cv, lgen, 1) == 0)
			ps_cv_keep(cv, lgen);	/* the waiter is not in the kernel yet (see the top) */
		ps_tidy(cv);
	}
	PS_TRACE("cvsignal", td, cv, uap->a[1], uap->a[2]);
	if (darwin_ps_trace && (uint32_t)uap->a[3] != 0) printf("darwinator: %s[%d] tid %d: cvsignal %#lx thread %#lx mutex %#lx tid %#lx flags %#lx\n", td->td_proc->p_comm, td->td_proc->p_pid, td->td_tid, (u_long)uap->a[0], (u_long)uap->a[3], (u_long)uap->a[4], (u_long)uap->a[6], (u_long)uap->a[7]);
	sx_xunlock(&ps_sx);
	td->td_retval[0] = 0;
	return (0);
}

static int
darwin_psynch_cvbroad(struct thread *td, struct darwin_args *uap)
{
	struct ps_ent *cv;
	/* psynch_cvbroad(cv, cvlsgen, cvugen, ...): the low word of cvlsgen is L, the low word of cvugen is diffgen, L minus the higher of U and S: the
	 * waiters this broadcast is for that no earlier signal or broadcast has covered, whether they sleep here already or are on their way */
	uint32_t lgen = (uint32_t)uap->a[1], diffgen = (uint32_t)uap->a[2];
	int announced = (int)(diffgen >> 8), woken;

	if (announced <= 0 || announced > PS_MAX_TOKENS) {
		/* libpthread calls cvbroad only when somebody counted itself as a waiter: a count read as 0 or out of range is a race of the words, not "nobody".  Dropping the
		 * broadcast then lost the wake of a waiter on its way into psynch_cvwait (the Metal driver's reply condition: the main thread slept for ever with L == S in user space) */
		if (darwin_debug >= 1)
			printf("darwinator: %s[%d]: cvbroad %#lx with diffgen %#x: one waiter assumed\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)uap->a[0], diffgen);
		announced = 1;
	}
	sx_xlock(&ps_sx);
	if ((cv = ps_find(td->td_proc, uap->a[0], true)) != NULL) {
		woken = ps_cv_wake(cv, lgen, INT_MAX);
		if (announced > woken) {
			cv->bn = MIN(cv->bn + announced - woken, PS_MAX_TOKENS);
			cv->bl = lgen;
		}
		ps_tidy(cv);
	}
	PS_TRACE("cvbroad", td, cv, uap->a[1], uap->a[2]);
	sx_xunlock(&ps_sx);
	td->td_retval[0] = 0;
	return (0);
}

/* read-write locks: a waiter sleeps until the unlock; the unlock wakes every waiter (they try again in user space) */
static int
darwin_psynch_rw_wait(struct thread *td, struct darwin_args *uap)
{
	struct ps_ent *e;
	int error;

	sx_xlock(&ps_sx);
	e = ps_find(td->td_proc, uap->a[0], true);
	error = e == NULL ? ENOMEM : ps_wait(e, 0);
	sx_xunlock(&ps_sx);
	td->td_retval[0] = 0;
	return (error);
}

static int
darwin_psynch_rw_unlock(struct thread *td, struct darwin_args *uap)
{
	struct ps_ent *e;

	sx_xlock(&ps_sx);
	if ((e = ps_find(td->td_proc, uap->a[0], false)) != NULL)
		ps_release(e, ps_unserved(e), false);
	sx_xunlock(&ps_sx);
	td->td_retval[0] = 0;
	return (0);
}

/* ---- Mach traps: the return value is a kern_return_t in the result register, not an errno ---- */

#define	KERN_SUCCESS		0
#define	KERN_INVALID_ADDRESS	1
#define	KERN_INVALID_ARGUMENT	4
#define	KERN_NOT_SUPPORTED	46
#define	MACH_SEND_INVALID_DEST	0x10000003
#define	VM_FLAGS_ANYWHERE	0x0001
#define	MACH_TASK_SELF		0x103
#define	MACH_HOST_SELF		0x203

static int
kr_of(struct thread *td, int error)
{
	if (error != 0 && darwin_debug >= 2)
		DPRINTF("%s[%d]: vm trap failed: error %d\n", td->td_proc->p_comm, td->td_proc->p_pid, error);
	td->td_retval[0] = error == 0 ? KERN_SUCCESS : error == EFAULT ? KERN_INVALID_ADDRESS : KERN_INVALID_ARGUMENT;
	return (0);
}

#define	VM_FLAGS_OVERWRITE	0x4000

/* anonymous memory: at the address (fixed; with VM_FLAGS_OVERWRITE over what is there), or anywhere, aligned to mask + 1 (a power of two) when a mask is given */
static int
mach_anon(struct thread *td, uint64_t *addrp, size_t size, int flags, int prot, uint64_t mask)
{
	struct mmap_args ma;
	uint64_t addr = 0, align = mask + 1, a2;
	int error;

	if ((error = copyin((void *)addrp, &addr, sizeof(addr))) != 0)
		return (error);
	ma.prot = prot;
	ma.fd = -1;
	ma.pos = 0;
	if (!(flags & VM_FLAGS_ANYWHERE)) {
		ma.addr = (void *)addr;
		ma.len = size;
		ma.flags = MAP_ANON | MAP_PRIVATE | MAP_FIXED | ((flags & VM_FLAGS_OVERWRITE) ? 0 : MAP_EXCL);
		if ((error = sys_mmap(td, &ma)) != 0)
			return (error);
		return (0);
	}
	if (mask != 0 && (align & (align - 1)) == 0 && align > PAGE_SIZE) {
		ma.addr = NULL;
		ma.len = size + align;
		ma.flags = MAP_ANON | MAP_PRIVATE;
		if ((error = sys_mmap(td, &ma)) != 0)
			return (error);
		addr = (uint64_t)td->td_retval[0];
		a2 = roundup2(addr, align);
		if (a2 > addr) {					/* the part before the aligned start, and the part after the end */
			struct munmap_args mu = { .addr = (void *)addr, .len = a2 - addr };

			(void)sys_munmap(td, &mu);
		}
		if (addr + size + align > a2 + size) {
			struct munmap_args mu = { .addr = (void *)(a2 + size), .len = addr + size + align - (a2 + size) };

			(void)sys_munmap(td, &mu);
		}
		addr = a2;
		return (copyout(&addr, (void *)addrp, sizeof(addr)));
	}
	ma.addr = NULL;
	ma.len = size;
	ma.flags = MAP_ANON | MAP_PRIVATE;
	if ((error = sys_mmap(td, &ma)) != 0)
		return (error);
	addr = (uint64_t)td->td_retval[0];
	return (copyout(&addr, (void *)addrp, sizeof(addr)));
}

static int
darwin_mach_vm_allocate(struct thread *td, struct darwin_args *uap)	/* (target, *addr, size, flags) */
{
	return (kr_of(td, mach_anon(td, (uint64_t *)uap->a[1], (size_t)uap->a[2], (int)uap->a[3], PROT_READ | PROT_WRITE, 0)));
}

static int
darwin_mach_vm_map(struct thread *td, struct darwin_args *uap)		/* (target, *addr, size, mask, flags, cur_protection): anonymous memory only */
{
	return (kr_of(td, mach_anon(td, (uint64_t *)uap->a[1], (size_t)uap->a[2], (int)uap->a[4], (int)uap->a[5] & 7, uap->a[3])));
}

static int
darwin_mach_vm_deallocate(struct thread *td, struct darwin_args *uap)	/* (target, addr, size) */
{
	struct munmap_args ma = { .addr = (void *)uap->a[1], .len = (size_t)uap->a[2] };

	/* XNU: nothing to remove is success (libsecurityd frees the empty out of line data of an error reply); munmap(2) says EINVAL */
	return (kr_of(td, ma.len == 0 ? 0 : sys_munmap(td, &ma)));
}

static int
darwin_mach_vm_protect(struct thread *td, struct darwin_args *uap)	/* (target, addr, size, set_maximum, prot) */
{
	struct mprotect_args ma = { .addr = (void *)uap->a[1], .len = (size_t)uap->a[2], .prot = (int)uap->a[4] & 7 };

	return (kr_of(td, sys_mprotect(td, &ma)));
}

static int
darwin_mach_timebase_info(struct thread *td, struct darwin_args *uap)	/* (*info): the absolute time is in nanoseconds */
{
	uint32_t tb[2] = { 1, 1 };

	return (kr_of(td, copyout(tb, (void *)uap->a[0], sizeof(tb))));
}

static int darwin_wait_chan;

static int
darwin_mach_wait_until(struct thread *td, struct darwin_args *uap)	/* (deadline, in nanoseconds of the clock of mach_absolute_time = the uptime) */
{
	int64_t left;
	int error = 0;

	for (;;) {
		left = (int64_t)uap->a[0] - (int64_t)darwin_mach_abs();
		if (left <= 0)
			break;
		error = tsleep((void *)&darwin_wait_chan, PCATCH, "machwait", MAX(1, (int)(left / (1000000000 / hz))));
		if (error != 0 && error != EWOULDBLOCK)
			break;
		error = 0;
	}
	td->td_retval[0] = error == 0 ? KERN_SUCCESS : 14 /* KERN_ABORTED */;
	return (0);
}

static const struct {
	int		num, nargs;
	sy_call_t	*fn;
	const char	*name;
} darwin_sync[] = {
#define	E(num, nargs, fn, name)	{ (num), (nargs), (sy_call_t *)(fn), (name) }
	E(301, 5, darwin_psynch_mutexwait,	"psynch_mutexwait"),
	E(302, 5, darwin_psynch_mutexdrop,	"psynch_mutexdrop"),
	E(303, 7, darwin_psynch_cvbroad,	"psynch_cvbroad"),
	E(304, 8, darwin_psynch_cvsignal,	"psynch_cvsignal"),
	E(305, 8, darwin_psynch_cvwait,		"psynch_cvwait"),
	E(306, 5, darwin_psynch_rw_wait,	"psynch_rw_rdlock"),
	E(307, 5, darwin_psynch_rw_wait,	"psynch_rw_wrlock"),
	E(308, 5, darwin_psynch_rw_unlock,	"psynch_rw_unlock"),
	E(309, 5, darwin_psynch_rw_unlock,	"psynch_rw_unlock2"),
	E(297, 5, darwin_psynch_rw_wait,	"psynch_rw_longrdlock"),
	E(298, 5, darwin_psynch_rw_wait,	"psynch_rw_yieldwrlock"),
	E(299, 5, darwin_psynch_rw_unlock,	"psynch_rw_downgrade"),
	E(300, 5, darwin_psynch_rw_wait,	"psynch_rw_upgrade"),
	E(367, 0, darwin_workq_open,		"workq_open"),
	E(368, 4, darwin_workq_kernreturn,	"workq_kernreturn"),
	/* Mach traps (DARWIN_MACH_BASE + n) */
	E(DARWIN_MACH_BASE + 10, 4, darwin_mach_vm_allocate,	"_kernelrpc_mach_vm_allocate_trap"),
	E(DARWIN_MACH_BASE + 12, 3, darwin_mach_vm_deallocate,	"_kernelrpc_mach_vm_deallocate_trap"),
	E(DARWIN_MACH_BASE + 14, 5, darwin_mach_vm_protect,	"_kernelrpc_mach_vm_protect_trap"),
	E(DARWIN_MACH_BASE + 15, 6, darwin_mach_vm_map,		"_kernelrpc_mach_vm_map_trap"),
	E(DARWIN_MACH_BASE + 89, 1, darwin_mach_timebase_info,	"mach_timebase_info_trap"),
	E(DARWIN_MACH_BASE + 90, 1, darwin_mach_wait_until,	"mach_wait_until_trap"),
#undef E
};

void
darwin_sync_syscalls_init(void)
{
	u_int i;

	for (i = 0; i < nitems(darwin_sync); i++) {
		int n = darwin_sync[i].num;

		darwin_sysent[n] = (struct sysent){ .sy_narg = darwin_sync[i].nargs, .sy_call = darwin_sync[i].fn,
		    .sy_auevent = AUE_NULL, .sy_thrcnt = SY_THR_STATIC };
		darwin_syscallnames[n] = darwin_sync[i].name;
	}
}
