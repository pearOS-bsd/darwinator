/*
 * Darwin x86-64 system call convention: "syscall" with the class in the top byte of rax and the number in the
 * rest (BSD calls are 0x2000000 + n); arguments in rdi, rsi, rdx, r10, r8, r9 and then on the stack; the result
 * is in rax (rdx) with the carry flag set on error.  FreeBSD's trap frame keeps r10 in tf_rcx, so the six
 * argument registers are consecutive there, and FreeBSD's return convention (carry flag, errno in rax) is the
 * same, so only the fetching of the number differs.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/proc.h>
#include <sys/sysent.h>
#include <sys/syscall.h>
#include <machine/frame.h>
#include <machine/pcb.h>
#include <x86/x86_var.h>
#include <machine/md_var.h>
#include <machine/cpufunc.h>
#include <machine/specialreg.h>
#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <sys/smp.h>
#include <sys/exec.h>
#include <vm/vm_extern.h>
#include <sys/lock.h>
#include <sys/rwlock.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>

extern uint64_t tsc_freq;

#include <bsm/audit_kevents.h>

#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/lock.h>
#include <sys/signalvar.h>
#include <machine/trap.h>
#include "darwinator.h"
#include "darwin_stats.h"
#include "mach_state.h"
#include "darwin_cpuid.h"

#define	NARGREGS_DARWIN	6

static void darwin_nofollow_prefix(struct syscall_args *sa);

int
darwin_fetch_syscall_args(struct thread *td)
{
	struct trapframe *frame = td->td_frame;
	struct syscall_args *sa = &td->td_sa;
	uint64_t rax = frame->tf_rax;
	int error = 0;
	bool native_sigreturn = false;

	sa->original_code = (u_int)rax;
	sa->code = (u_int)(rax & 0xffffff);
	switch ((rax >> 24) & 0xff) {
	case DARWIN_CLASS_UNIX:
		if (sa->code >= DARWIN_MACHDEP_BASE)	/* the numbers from the base up are the machdep calls' */
			sa->code = (u_int)darwin_nsyscalls;
		break;
	case DARWIN_CLASS_MACHDEP:
		sa->code = sa->code < 64 ? sa->code + DARWIN_MACHDEP_BASE : (u_int)darwin_nsyscalls;
		break;
	case DARWIN_CLASS_MACH:		/* Mach traps: 0x1000000 | n */
		sa->code = sa->code < 128 ? sa->code + DARWIN_MACH_BASE : (u_int)darwin_nsyscalls;
		break;
	case 0:					/* no class: the signal trampoline of the kernel returning with FreeBSD's sigreturn */
		if (sa->code == SYS_sigreturn)
			native_sigreturn = true;
		else
			sa->code = (u_int)darwin_nsyscalls;
		break;
	default:				/* Mach traps and diag calls are not implemented yet */
		sa->code = (u_int)darwin_nsyscalls;
		break;
	}
	if (darwin_debug >= 2) {
		char path[160] = "";
		const char *nm = sa->code < (u_int)darwin_nsyscalls && darwin_syscallnames[sa->code] != NULL ? darwin_syscallnames[sa->code] : "?";
		size_t done;

		/* the path of the calls that take one (first argument, or the second of the *at calls) */
		if ((rax >> 24) == 2) {
			switch (rax & 0xffffff) {
			case 5: case 33: case 58: case 338: case 340: case 398: case 274:
				(void)copyinstr((void *)frame->tf_rdi, path, sizeof(path), &done); break;
			case 463: case 470:
				(void)copyinstr((void *)frame->tf_rsi, path, sizeof(path), &done); break;
			case 336:						/* proc_info: callnum, pid, flavor */
				snprintf(path, sizeof(path), "callnum %ld pid %ld flavor %ld", (long)frame->tf_rdi, (long)frame->tf_rsi, (long)frame->tf_rdx);
				break;
			case 92:						/* fcntl: the command */
				snprintf(path, sizeof(path), "fd %ld cmd %ld arg %#lx", (long)frame->tf_rdi, (long)frame->tf_rsi, (u_long)frame->tf_rdx);
				break;
			case 202: {						/* sysctl: the numbers of the name */
				int mib[6] = { 0 }, n = (int)frame->tf_rsi > 6 ? 6 : (int)frame->tf_rsi, q;
				size_t l = 0;

				if (copyin((void *)frame->tf_rdi, mib, n * sizeof(int)) == 0)
					for (q = 0; q < n; q++)
						l += snprintf(path + l, sizeof(path) - l, "%d ", mib[q]);
				if (n >= 2 && mib[0] == 0 && mib[1] == 3)		/* name to oid: the name is the new value */
					(void)copyinstr((void *)frame->tf_r8, path + l, sizeof(path) - l, &done);
				break;
			}
			}
		}
		printf("darwinator: %s[%d]: syscall %#lx -> %s %s\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)rax, nm, path);
	}
	if (native_sigreturn)
		sa->callp = &sysent[SYS_sigreturn];
	else if (sa->code >= (u_int)darwin_nsyscalls)
		sa->callp = &nosys_sysent;
	else
		sa->callp = &darwin_sysent[sa->code];

	memcpy(sa->args, &frame->tf_rdi, sizeof(sa->args[0]) * NARGREGS_DARWIN);
	if (sa->code == 0 && ((rax >> 24) & 0xff) == DARWIN_CLASS_UNIX) {
		/* syscall(2): the number is the first argument and the others move up by one (libc's syscall(), used by libraries that call by number) */
		u_int c = (u_int)frame->tf_rdi;

		sa->code = c != 0 && c < (u_int)darwin_nsyscalls ? c : (u_int)darwin_nsyscalls;
		sa->callp = sa->code >= (u_int)darwin_nsyscalls ? &nosys_sysent : &darwin_sysent[sa->code];
		memmove(&sa->args[0], &sa->args[1], sizeof(sa->args[0]) * (NARGREGS_DARWIN - 1));
		if (sa->callp->sy_narg > NARGREGS_DARWIN - 1) {
			error = copyin((caddr_t)frame->tf_rsp + sizeof(register_t), &sa->args[NARGREGS_DARWIN - 1],
			    (sa->callp->sy_narg - (NARGREGS_DARWIN - 1)) * sizeof(sa->args[0]));
			if (error != 0)
				return (error);
		}
	} else if (sa->callp->sy_narg > NARGREGS_DARWIN) {
		error = copyin((caddr_t)frame->tf_rsp + sizeof(register_t), &sa->args[NARGREGS_DARWIN],
		    (sa->callp->sy_narg - NARGREGS_DARWIN) * sizeof(sa->args[0]));
		if (error != 0)
			return (error);
	}
	darwin_nofollow_prefix(sa);
	td->td_retval[0] = 0;
	td->td_retval[1] = frame->tf_rdx;
	return (0);
}

/*
 * "/.nofollow/PATH" (XNU's namei): PATH is an absolute path that is looked up without following a symbolic link in any component (NOFOLLOW_ANY).
 * WebKit's sandbox directory code (FileSystem::createTemporaryDirectory style) opens the per-user cache and temp directories like that.  Here the prefix is stripped by moving
 * the user pointer 10 bytes on, for the calls whose first argument (second for the *at calls) is a path; the lookup then follows links as an ordinary one (the check that no
 * component is a link is not made).
 */
static void
darwin_nofollow_prefix(struct syscall_args *sa)
{
	static const char pre[] = "/.nofollow/";
	char b[sizeof(pre) - 1];
	int idx;

	if (sa->callp == &nosys_sysent || sa->original_code >> 24 != 2)
		return;
	switch (sa->code) {
	case 5: case 10: case 12: case 15: case 16: case 33: case 34: case 58: case 136: case 137: case 220: case 234: case 236: case 238: case 240:
	case 338: case 340: case 398: case 188: case 190:
		idx = 0;
		break;
	case 463: case 466: case 467: case 468: case 469: case 470: case 472: case 473: case 475:
		idx = 1;
		break;
	default:
		return;
	}
	if (sa->args[idx] == 0 || copyin((const void *)sa->args[idx], b, sizeof(b)) != 0 || memcmp(b, pre, sizeof(b)) != 0)
		return;
	sa->args[idx] += sizeof(pre) - 2;		/* keeps the slash that ends the prefix */
}

/* the TSD base of a thread (what it set with thread_fast_set_cthread_self) */
uint64_t
darwin_thread_tsd(struct thread *td)
{
	return (td->td_pcb != NULL ? td->td_pcb->pcb_gsbase : 0);
}

/*
 * Machdep class (3), number 3: thread_fast_set_cthread_self(base): the base of the thread's TSD block, which
 * libpthread keeps in %gs (reads like %gs:0 are how userland finds its thread).  The same as FreeBSD's
 * sysarch(AMD64_SET_GSBASE).
 */
static int
darwin_set_tsd_base(struct thread *td, struct darwin_args *uap)
{
	uint64_t base = (uint64_t)uap->a[0];

	if (base >= td->td_proc->p_sysent->sv_maxuser)
		return (EINVAL);
	set_pcb_flags(td->td_pcb, PCB_FULL_IRET);
	td->td_pcb->pcb_gsbase = base;
	td->td_frame->tf_gs = _ugssel;
	return (0);
}

void
darwin_machdep_syscalls_init(void)
{
	const int n = DARWIN_MACHDEP_BASE + 3;

	darwin_sysent[n] = (struct sysent){ .sy_narg = 1, .sy_call = (sy_call_t *)darwin_set_tsd_base,
	    .sy_auevent = AUE_NULL, .sy_thrcnt = SY_THR_STATIC };
	darwin_syscallnames[n] = "thread_fast_set_cthread_self";
}

/*
 * The signal frame in Darwin's layout.  FreeBSD's sendsig builds its frame (sigframe: a ucontext, a siginfo, and above it the saved
 * floating point state); the handler of a Darwin program expects a Darwin ucontext (the registers of the interrupted code in
 * ucontext->uc_mcontext->ss) as its third argument.  After FreeBSD's sendsig the frame is moved down by 768 bytes (the trampoline of the
 * kernel finds the frame at the stack pointer and goes back with FreeBSD's sigreturn, so the frame itself stays as it was) and a
 * Darwin ucontext + mcontext64 (the registers, the exception state; no floating point state) is put in the room that this makes, above it.
 * A handler that changes the registers in the Darwin context changes nothing (sigreturn restores from FreeBSD's copy).
 */
#include <sys/ucontext.h>
#include <machine/sigframe.h>

struct darwin_ucontext64 {
	int32_t		uc_onstack;
	uint32_t	uc_sigmask;
	uint64_t	ss_sp, ss_size;
	int32_t		ss_flags, pad0;
	uint64_t	uc_link, uc_mcsize, uc_mcontext;
};
struct darwin_mcontext64 {
	uint16_t	trapno, cpu;
	uint32_t	err;
	uint64_t	faultvaddr;
	uint64_t	rax, rbx, rcx, rdx, rdi, rsi, rbp, rsp, r8, r9, r10, r11, r12, r13, r14, r15, rip, rflags, cs, fs, gs;
	uint8_t		fpstate[524];
	uint32_t	pad1;
};
#define	DARWIN_FRAME_ROOM	768
_Static_assert(sizeof(struct darwin_ucontext64) == 56, "ucontext of Darwin");
_Static_assert(sizeof(struct darwin_ucontext64) + sizeof(struct darwin_mcontext64) <= DARWIN_FRAME_ROOM, "room for the context");
_Static_assert(sizeof(struct darwin_mcontext64) == 712, "mcontext64 of Darwin");

static void (*native_sendsig)(sig_t, ksiginfo_t *, sigset_t *);

/*
 * A general protection fault (an address that is not canonical, a privileged instruction) is SIGSEGV on macOS, with si_code 0 and no
 * address (xnu: EXC_BAD_ACCESS / EXC_I386_GPFLT; observed on 26.7.2).  FreeBSD raises SIGBUS and has no hook of the ABI for this trap,
 * so SIGBUS of a Darwin process is always "caught" (the sentinel catcher) and darwin_sendsig turns the signal into the right one, or
 * ends the process with the signal's default action.  Called at exec and when the program sets SIGBUS back to the default.
 */
void
darwin_bus_catch(struct proc *p)
{
	struct sigacts *ps = p->p_sigacts;
	int idx = _SIG_IDX(SIGBUS);

	mtx_lock(&ps->ps_mtx);
	if (ps->ps_sigact[idx] == SIG_DFL) {
		ps->ps_sigact[idx] = DARWIN_EXC_CATCHER;
		SIGEMPTYSET(ps->ps_catchmask[idx]);
		SIGDELSET(ps->ps_sigignore, SIGBUS);
		SIGADDSET(ps->ps_sigcatch, SIGBUS);
		SIGADDSET(ps->ps_siginfo, SIGBUS);
		SIGADDSET(ps->ps_signodefer, SIGBUS);
	}
	mtx_unlock(&ps->ps_mtx);
}

/* the number of a trap as a Mac has it (the vector of x86), FreeBSD's numbers differ for these */
uint16_t
darwin_trapno(int trapno)
{
	switch (trapno) {
	case T_PRIVINFLT: return (6);
	case T_PROTFLT: return (13);
	case T_PAGEFLT: return (14);
	case T_BPTFLT: return (3);
	case T_TRCTRAP: return (1);
	case T_DIVIDE: return (0);
	case T_OFLOW: return (4);
	case T_BOUND: return (5);
	case T_DNA: return (7);
	case T_SEGNPFLT: return (11);
	case T_STKFLT: return (12);
	case T_ARITHTRAP: return (16);
	case T_ALIGNFLT: return (17);
	case T_MCHK: return (18);
	case T_XMMFLT: return (19);
	}
	return ((uint16_t)trapno);
}

/*
 * A Mach exception handler took a fault of a program that also has a signal handler for it: no frame is built, but FreeBSD's trapsignal() blocks the signal after
 * sendsig returns (postsig_done).  The mask that the thread had is put back on its way to user space.
 */
static MALLOC_DEFINE(M_DMASK, "dsigmask", "darwinator signal masks");
struct dmask {
	LIST_ENTRY(dmask) link;
	struct thread	*td;
	lwpid_t		 tid;
	sigset_t	 mask;
};
static LIST_HEAD(, dmask) dmasks = LIST_HEAD_INITIALIZER(dmasks);
static struct mtx dmask_mtx;
MTX_SYSINIT(darwin_dmask, &dmask_mtx, "dsigmask", MTX_DEF);

static void
dmask_ast(struct thread *td, int asts __unused)
{
	struct dmask *m, *next;

	mtx_lock(&dmask_mtx);
	LIST_FOREACH_SAFE(m, &dmasks, link, next)
		if (m->td == td) {
			LIST_REMOVE(m, link);
			if (m->tid == td->td_tid)
				break;
			free(m, M_DMASK);		/* of a thread that ended */
		}
	mtx_unlock(&dmask_mtx);
	if (m != NULL) {
		PROC_LOCK(td->td_proc);
		td->td_sigmask = m->mask;
		PROC_UNLOCK(td->td_proc);
		free(m, M_DMASK);
	}
}

static void
dmask_keep(struct thread *td, const sigset_t *mask)
{
	struct dmask *m = malloc(sizeof(*m), M_DMASK, M_WAITOK);

	m->td = td;
	m->tid = td->td_tid;
	m->mask = *mask;
	mtx_lock(&dmask_mtx);
	LIST_INSERT_HEAD(&dmasks, m, link);
	mtx_unlock(&dmask_mtx);
	ast_sched(td, TAD_MOD2);
}

static void
darwin_sendsig(sig_t catcher, ksiginfo_t *ksi, sigset_t *mask)
{
	struct thread *td = curthread;
	struct proc *p = td->td_proc;
	struct sigacts *psp = p->p_sigacts;
	struct trapframe *regs = td->td_frame;
	struct sigframe *sf;
	struct darwin_ucontext64 *du;
	struct darwin_mcontext64 *dm;
	char *buf, *base, *xf_end, *newbase;
	size_t len;
	ksiginfo_t gp;
	bool siginfo, redirected = false;
	int i;

	if (ksi->ksi_signo == SIGBUS && ksi->ksi_trapno == T_PROTFLT) {	/* see darwin_bus_catch */
		gp = *ksi;
		gp.ksi_signo = SIGSEGV;
		gp.ksi_code = 0;
		gp.ksi_addr = NULL;
		ksi = &gp;
		if (!SIGISMEMBER(psp->ps_sigcatch, SIGSEGV) || SIGISMEMBER(td->td_sigmask, SIGSEGV)) {
			mtx_unlock(&psp->ps_mtx);
			sigexit(td, SIGSEGV);
			/* NOTREACHED */
		}
		catcher = psp->ps_sigact[_SIG_IDX(SIGSEGV)];
		redirected = true;
	}
	siginfo = SIGISMEMBER(psp->ps_siginfo, ksi->ksi_signo);
	if (catcher == DARWIN_EXC_CATCHER) {			/* a fault of a process with Mach exception handlers: the handler port gets the exception, the thread goes on with its answer */
		int r;

		mtx_unlock(&psp->ps_mtx);
		PROC_UNLOCK(p);
		r = darwin_exc_raise(td, ksi);			/* (a signal sent by a program is no exception) */
		if (r != 0)
			darwin_exc_crash(td, ksi);
		PROC_LOCK(p);
		mtx_lock(&psp->ps_mtx);
		if (r == 0)
			return;
		mtx_unlock(&psp->ps_mtx);
		sigexit(td, ksi->ksi_signo);			/* no handler for this fault, or it failed: the signal's default action */
		/* NOTREACHED */
	}
	if (ksi->ksi_trapno != 0) {				/* the Mach exception comes before the program's own signal handler */
		int r;

		mtx_unlock(&psp->ps_mtx);
		PROC_UNLOCK(p);
		r = darwin_exc_raise(td, ksi);
		if (r == 0)
			dmask_keep(td, &td->td_sigmask);
		PROC_LOCK(p);
		mtx_lock(&psp->ps_mtx);
		if (r == 0)
			return;
	}
	native_sendsig(catcher, ksi, mask);
	if (redirected) {		/* the caller applies SIGBUS's mask and flags; the frame is SIGSEGV's */
		SIGSETOR(td->td_sigmask, psp->ps_catchmask[_SIG_IDX(SIGSEGV)]);
		if (!SIGISMEMBER(psp->ps_signodefer, SIGSEGV))
			SIGADDSET(td->td_sigmask, SIGSEGV);
	}
	if (!siginfo)
		return;
	/* both locks are held again: let go of them for the copies, in the order that FreeBSD's sendsig does */
	mtx_unlock(&psp->ps_mtx);
	PROC_UNLOCK(p);
	base = (char *)regs->tf_rsp;
	buf = malloc(sizeof(*sf) + 4096, M_DARWIN, M_WAITOK | M_ZERO);
	if (copyin(base, buf, sizeof(*sf)) != 0)
		goto out;
	sf = (struct sigframe *)buf;
	xf_end = base + sizeof(*sf);
	if (sf->sf_uc.uc_mcontext.mc_xfpustate != 0)
		xf_end = (char *)(uintptr_t)sf->sf_uc.uc_mcontext.mc_xfpustate + sf->sf_uc.uc_mcontext.mc_xfpustate_len;
	len = xf_end - base;
	if (len > sizeof(*sf) + 4096 || (char *)regs->tf_rdx != (char *)&((struct sigframe *)base)->sf_uc)
		goto out;
	if (len > sizeof(*sf) && copyin(base + sizeof(*sf), buf + sizeof(*sf), len - sizeof(*sf)) != 0)
		goto out;
	newbase = base - DARWIN_FRAME_ROOM;
	if (sf->sf_uc.uc_mcontext.mc_xfpustate != 0)
		sf->sf_uc.uc_mcontext.mc_xfpustate -= DARWIN_FRAME_ROOM;
	{	/* the Darwin context, built in the room above the moved frame */
		struct { struct darwin_ucontext64 u; struct darwin_mcontext64 m; } d;
		mcontext_t *mc = &sf->sf_uc.uc_mcontext;
		char *dbase = xf_end - DARWIN_FRAME_ROOM;

		memset(&d, 0, sizeof(d));
		du = &d.u; dm = &d.m;
		du->uc_onstack = mc->mc_onstack;
		for (i = 1; i <= 32; i++)
			if (SIGISMEMBER(sf->sf_uc.uc_sigmask, i))
				du->uc_sigmask |= 1U << (i - 1);
		du->ss_sp = (uint64_t)(uintptr_t)sf->sf_uc.uc_stack.ss_sp;
		du->ss_size = sf->sf_uc.uc_stack.ss_size;
		du->ss_flags = sf->sf_uc.uc_stack.ss_flags;
		du->uc_mcsize = sizeof(*dm);
		du->uc_mcontext = (uint64_t)(uintptr_t)(dbase + sizeof(*du));
		dm->trapno = darwin_trapno(mc->mc_trapno); dm->err = (uint32_t)mc->mc_err; dm->faultvaddr = mc->mc_addr;
		dm->rax = mc->mc_rax; dm->rbx = mc->mc_rbx; dm->rcx = mc->mc_rcx; dm->rdx = mc->mc_rdx; dm->rdi = mc->mc_rdi; dm->rsi = mc->mc_rsi;
		dm->rbp = mc->mc_rbp; dm->rsp = mc->mc_rsp; dm->r8 = mc->mc_r8; dm->r9 = mc->mc_r9; dm->r10 = mc->mc_r10; dm->r11 = mc->mc_r11;
		dm->r12 = mc->mc_r12; dm->r13 = mc->mc_r13; dm->r14 = mc->mc_r14; dm->r15 = mc->mc_r15; dm->rip = mc->mc_rip; dm->rflags = mc->mc_rflags;
		dm->cs = mc->mc_cs; dm->fs = mc->mc_fs; dm->gs = mc->mc_gs;
		if (copyout(buf, newbase, len) != 0 || copyout(&d, dbase, sizeof(d)) != 0) {
			PROC_LOCK(p);
			sigexit(td, SIGILL);
		}
		regs->tf_rsp = (long)newbase;
		regs->tf_rsi = (register_t)&((struct sigframe *)newbase)->sf_si;
		regs->tf_rdx = (register_t)dbase;		/* arg 3: Darwin's ucontext */
	}
out:
	free(buf, M_DARWIN);
	PROC_LOCK(p);
	mtx_lock(&psp->ps_mtx);
}

void
darwin_sigframe_init(struct sysentvec *sv)
{
	native_sendsig = sv->sv_sendsig;
	sv->sv_sendsig = darwin_sendsig;
}

void
darwin_sigmask_init(void)
{
	ast_register(TAD_MOD2, ASTR_ASTF_REQUIRED, 0, dmask_ast);	/* FreeBSD spells it so */
}

void
darwin_sigmask_fini(void)
{
	struct dmask *m;

	ast_deregister(TAD_MOD2);
	while ((m = LIST_FIRST(&dmasks)) != NULL) {
		LIST_REMOVE(m, link);
		free(m, M_DMASK);
	}
}

/*
 * The comm page: Darwin maps a read only page at 0x7fffffe00000 in every process, and libSystem reads the CPU capabilities, the number of CPUs and (for mach_absolute_time) the
 * time base from it.  The layout is that of xnu's cpu_capabilities.h; the bytes of the CPU part were read from a Mac (tools/macprobe), the time is the TSC of this machine.
 *   0x00 signature "commpage 64-bit"   0x10 capabilities (64 bit)   0x1e version (14)   0x20 capabilities (32 bit)   0x22 ncpus   0x34 active, 0x35 physical, 0x36 logical cpus
 *   0x50 nt_tsc_base (64)   0x58 nt_scale (32)   0x5c nt_shift (32)   0x60 nt_ns_base (64)   0x68 nt_generation (32, 0 means that the time is being changed)
 * mach_absolute_time is ((tsc - nt_tsc_base) << nt_shift) * nt_scale >> 32 + nt_ns_base (in nanoseconds: the timebase of an Intel Mac is 1/1).
 */
#define	DARWIN_COMMPAGE_ADDR	0x7fffffe00000UL
/* one wired page that every Darwin process maps read only (as XNU): what the kernel writes in it later (the ATM diagnostic flag) is seen by programs that already run */
static vm_object_t darwin_commpage_obj;
static uint8_t *darwin_commpage;

/*
 * hw.optional.<name>: what XNU answers from CPUID.  Apple's code asks it which vector unit it may use (CAVectorUnit_Examine in libAudioToolboxUtility asks for avx512f, avx2_0,
 * avx1_0, sse4_2, sse4_1, sse3, sse2); with no answer it takes scalar paths that no Intel Mac runs, and the sample rate converter's scalar one then aborts the player.
 * AVX and later also need the kernel to save the registers (XCR0).  Returns 0 or 1, and -1 for a name that is not in the list.
 */
int
darwin_cpu_optional(const char *name)
{
	enum { ALWAYS, F1, F2, F7 };
	static const struct { const char *name; int reg; uint32_t bit; bool ymm, zmm; } opt[] = {
		{ "floatingpoint", ALWAYS }, { "x86_64", ALWAYS },
		{ "mmx", F1, CPUID_MMX }, { "sse", F1, CPUID_SSE }, { "sse2", F1, CPUID_SSE2 },
		{ "sse3", F2, CPUID2_SSE3 }, { "supplementalsse3", F2, CPUID2_SSSE3 }, { "sse4_1", F2, CPUID2_SSE41 }, { "sse4_2", F2, CPUID2_SSE42 },
		{ "aes", F2, CPUID2_AESNI }, { "rdrand", F2, CPUID2_RDRAND },
		{ "avx1_0", F2, CPUID2_AVX, true }, { "f16c", F2, CPUID2_F16C, true }, { "fma", F2, CPUID2_FMA, true },
		{ "enfstrg", F7, CPUID_STDEXT_ERMS }, { "bmi1", F7, CPUID_STDEXT_BMI1 }, { "bmi2", F7, CPUID_STDEXT_BMI2 }, { "adx", F7, CPUID_STDEXT_ADX },
		{ "hle", F7, CPUID_STDEXT_HLE }, { "rtm", F7, CPUID_STDEXT_RTM }, { "mpx", F7, CPUID_STDEXT_MPX }, { "sgx", F7, CPUID_STDEXT_SGX },
		{ "avx2_0", F7, CPUID_STDEXT_AVX2, true },
		{ "avx512f", F7, CPUID_STDEXT_AVX512F, true, true }, { "avx512cd", F7, CPUID_STDEXT_AVX512CD, true, true },
		{ "avx512dq", F7, CPUID_STDEXT_AVX512DQ, true, true }, { "avx512ifma", F7, CPUID_STDEXT_AVX512IFMA, true, true },
		{ "avx512bw", F7, CPUID_STDEXT_AVX512BW, true, true }, { "avx512vl", F7, CPUID_STDEXT_AVX512VL, true, true },
	};
	uint64_t xcr0 = (rcr4() & CR4_XSAVE) != 0 ? rxcr(XCR0) : 0;
	u_int i;

	for (i = 0; i < nitems(opt); i++) {
		if (strcmp(opt[i].name, name) != 0)
			continue;
		if (opt[i].ymm && (xcr0 & XFEATURE_AVX) != XFEATURE_AVX)
			return (0);
		if (opt[i].zmm && (xcr0 & XFEATURE_AVX512) != XFEATURE_AVX512)
			return (0);
		switch (opt[i].reg) {
		case F1: return ((cpu_feature & opt[i].bit) != 0);
		case F2: return ((cpu_feature2 & opt[i].bit) != 0);
		case F7: return ((cpu_stdext_feature & opt[i].bit) != 0);
		}
		return (1);
	}
	return (-1);
}

/* _cpu_capabilities as XNU's commpage_init_cpu_capabilities makes it (cpu_capabilities.h): what the processor and the kernel really have */
static uint64_t
darwin_commpage_caps(void)
{
	static const struct { const char *name; int bit; } opt[] = {	/* hw.optional.<name> and its bit */
		{ "mmx", 0 }, { "sse", 1 }, { "sse2", 2 }, { "sse3", 3 }, { "supplementalsse3", 8 }, { "sse4_1", 10 }, { "sse4_2", 11 },
		{ "aes", 12 }, { "avx1_0", 24 }, { "rdrand", 25 }, { "f16c", 26 }, { "enfstrg", 27 }, { "fma", 28 }, { "avx2_0", 29 },
		{ "bmi1", 30 }, { "bmi2", 31 }, { "rtm", 32 }, { "hle", 33 }, { "adx", 34 }, { "avx512f", 38 }, { "avx512cd", 39 },
		{ "avx512dq", 40 }, { "avx512bw", 41 }, { "avx512ifma", 42 }, { "avx512vl", 44 } };
	u_int r[4] = { 0, 0, 0, 0 };
	uint64_t bits = 0x80;			/* kFastThreadLocalStorage */
	u_int i;

	if (mp_ncpus == 1)
		bits |= 0x8000;				/* kUP */
	bits |= (uint64_t)MIN(mp_ncpus, 255) << 16;	/* kNumCPUs */
	bits |= cpu_clflush_line_size == 128 ? 0x40 : cpu_clflush_line_size == 32 ? 0x10 : 0x20;
	for (i = 0; i < nitems(opt); i++)
		if (darwin_cpu_optional(opt[i].name) == 1)
			bits |= 1ULL << opt[i].bit;
	if (cpu_high >= 7)
		cpuid_count(7, 0, r);
	if (r[1] & (1u << 18))
		bits |= 1ULL << 35;			/* kHasRDSEED */
	if (darwin_cpu_optional("avx512f") == 1) {
		static const struct { u_int bit; int to; } z[] = { { 1, 43 }, { 9, 45 }, { 10, 46 }, { 11, 47 }, { 12, 48 }, { 14, 49 } };	/* of ECX */

		for (i = 0; i < nitems(z); i++)
			if (r[2] & (1u << z[i].bit))
				bits |= 1ULL << z[i].to;
	}
	return (bits);
}

void
darwin_commpage_init(void)
{
	/* the CPU part of the page, from a Mac, at its offsets (0x4d and 0x4e are the kernel page shift and the page shift: 12) */
	static const struct { int off; uint8_t v[8]; } head[] = {
		{ 0x18, { 0, 0, 0, 0, 0, 0, 0x0e, 0 } },			/* the version (14) is at 0x1e */
		{ 0x48, { 0x01, 0, 0, 0, 0x01, 0x0c, 0x0c, 0 } },
	};
	int hi;
	uint64_t base = rdtsc();
	uint32_t scale = (uint32_t)(((uint64_t)1000000000 << 32) / (tsc_freq != 0 ? tsc_freq : 2000000000ULL));
	uint32_t gen = 1, shift = 0;
	uint64_t nsbase;
	uint8_t n = (uint8_t)mp_ncpus;
	struct timespec upts;

	nanouptime(&upts);			/* mach_absolute_time starts at the uptime of the kernel (it started at the load of the module): the deadlines that a program gives (timers, mach_wait_until) are compared with the uptime in the kernel */
	nsbase = (uint64_t)upts.tv_sec * 1000000000ULL + (uint64_t)upts.tv_nsec;

	{
		vm_page_t m;

		darwin_commpage_obj = vm_pager_allocate(OBJT_PHYS, NULL, PAGE_SIZE, VM_PROT_ALL, 0, NULL);
		VM_OBJECT_WLOCK(darwin_commpage_obj);
		m = vm_page_grab(darwin_commpage_obj, 0, VM_ALLOC_WIRED | VM_ALLOC_ZERO);
		vm_page_valid(m);
		vm_page_xunbusy(m);
		VM_OBJECT_WUNLOCK(darwin_commpage_obj);
		darwin_commpage = (uint8_t *)PHYS_TO_DMAP(VM_PAGE_TO_PHYS(m));
	}
	memcpy(darwin_commpage, "commpage 64-bit", 16);
	for (hi = 0; hi < (int)nitems(head); hi++)
		memcpy(darwin_commpage + head[hi].off, head[hi].v, 8);
	{	/* the processor: the same values sysctl and host_info give */
		uint64_t caps = darwin_commpage_caps(), mem = ptoa((uint64_t)physmem);
		uint32_t caps32 = (uint32_t)caps, family = darwin_cpuinfo()->cpuid_cpufamily;
		uint16_t line = (uint16_t)cpu_clflush_line_size;

		memcpy(darwin_commpage + 0x10, &caps, 8);
		memcpy(darwin_commpage + 0x20, &caps32, 4);
		memcpy(darwin_commpage + 0x26, &line, 2);
		memcpy(darwin_commpage + 0x38, &mem, 8);
		memcpy(darwin_commpage + 0x40, &family, 4);
	}
	darwin_commpage[0x22] = n; darwin_commpage[0x34] = n; darwin_commpage[0x36] = n;
	darwin_commpage[0x35] = (uint8_t)(mp_ncores > 0 ? mp_ncores : mp_ncpus);
	darwin_commpage[0x37] = 1;		/* one cluster */
	memcpy(darwin_commpage + 0x50, &base, 8);
	memcpy(darwin_commpage + 0x58, &scale, 4);
	memcpy(darwin_commpage + 0x5c, &shift, 4);
	memcpy(darwin_commpage + 0x60, &nsbase, 8);
	memcpy(darwin_commpage + 0x68, &gen, 4);
}

/*
 * The same sum as libSystem's mach_absolute_time over the same TSC.  A deadline that a program gives (mk_timer, a kqueue timer with NOTE_MACHTIME | NOTE_ABSOLUTE, mach_wait_until) is
 * measured with this clock, not with nanouptime: the two are apart (hundreds of microseconds with kvmclock), a timer then fired before its deadline, and CoreFoundation's run loop, which
 * sleeps for ever when its timeout message comes early, never returned from CFRunLoopRunInMode.
 */
uint64_t
darwin_mach_abs(void)
{
	uint64_t base, nsbase;
	uint32_t scale;

	memcpy(&base, darwin_commpage + 0x50, 8);
	memcpy(&scale, darwin_commpage + 0x58, 4);
	memcpy(&nsbase, darwin_commpage + 0x60, 8);
	return ((uint64_t)(((__uint128_t)(rdtsc() - base) * scale) >> 32) + nsbase);
}

int
darwin_commpage_map(struct vmspace *vms)
{
	vm_map_t map = &vms->vm_map;
	int rv;

	vm_object_reference(darwin_commpage_obj);
	rv = vm_map_fixed(map, darwin_commpage_obj, 0, DARWIN_COMMPAGE_ADDR, PAGE_SIZE, VM_PROT_READ, VM_PROT_READ,
	    MAP_CHECK_EXCL | MAP_INHERIT_SHARE | MAP_ACC_NO_CHARGE | MAP_DISABLE_COREDUMP);
	if (rv != KERN_SUCCESS) {
		vm_object_deallocate(darwin_commpage_obj);
		return (vm_mmap_to_errno(rv));
	}
	return (0);
}

/* at unload (no Darwin process is left: the mappings keep their own references) */
void
darwin_commpage_fini(void)
{
	vm_page_t m;

	if (darwin_commpage_obj == NULL)
		return;
	VM_OBJECT_WLOCK(darwin_commpage_obj);
	m = vm_page_lookup(darwin_commpage_obj, 0);
	if (m != NULL)
		vm_page_unwire(m, PQ_INACTIVE);
	VM_OBJECT_WUNLOCK(darwin_commpage_obj);
	vm_object_deallocate(darwin_commpage_obj);
	darwin_commpage_obj = NULL;
}

/* host_set_atm_diagnostic_flag: the word libsystem_trace reads at _COMM_PAGE_ATM_DIAGNOSTIC_CONFIG (0x48): 1 info, 2 debug, 8 stream, ... */
void
darwin_commpage_set_atm_config(uint32_t flags)
{
	atomic_store_rel_32((volatile uint32_t *)(darwin_commpage + 0x48), flags);
}

/* the stack of a Mac program is near 0x7ff7bfeff000 (the shared region of the dyld cache starts at 0x7ff800000000 and the comm page is at 0x7fffffe00000) */
void
darwin_stack_init(struct sysentvec *sv)
{
	sv->sv_usrstack = 0x7ff7c0000000UL;
	sv->sv_psstrings = sv->sv_usrstack - sizeof(struct ps_strings);
}

/*
 * The CPU number of a Mach-O program on x86_64.  libplatform's _os_cpu_number() (inlined into libdispatch's continuation allocator, libmalloc's magazines and nano zone, libpthread's
 * pthread_cpu_number_np, ...) is `sidt; return limit & 0xfff`: XNU encodes the number of the CPU in the limit of its IDT.  FreeBSD's limit is 0xfff on every CPU, so every program saw CPU 4095;
 * libdispatch indexes its continuation heap with it without a modulo (heap[4095] is 32 GB past the heap: MallocScribble=1 crashed every program at its first dispatch_async, SIGSEGV in
 * _dispatch_alloc_continuation_from_heap), and everything else only works because it takes the number modulo something.  Each CPU gets the limit 0x1000 | cpu (the gates are 256 * 16 bytes:
 * the limit only has to be 0xfff or more).  Undone at unload.
 */
static void
darwin_idt_limit_cb(void *arg)
{
	struct region_descriptor r;

	__asm __volatile("sidt %0" : "=m" (r));
	r.rd_limit = arg == NULL ? (0x1000 | (PCPU_GET(cpuid) & 0xfff)) : 0xfff;
	lidt(&r);
}

void
darwin_cpu_number_init(void)
{
	smp_rendezvous(NULL, darwin_idt_limit_cb, NULL, NULL);
}

void
darwin_cpu_number_fini(void)
{
	smp_rendezvous(NULL, darwin_idt_limit_cb, NULL, (void *)1);
}
