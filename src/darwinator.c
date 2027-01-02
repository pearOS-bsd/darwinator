/*
 * darwinator: runs Mach-O executables on FreeBSD.  The module registers an image activator for Mach-O files
 * (macho.c) and a system call table with the Darwin numbers (syscalls.c); a process started from a Mach-O file
 * gets this table as its p_sysent, the way a Linux process gets the table of linux.ko.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/module.h>
#include <sys/exec.h>
#include <sys/imgact.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/errno.h>

#include "darwinator.h"
#include "memorystatus.h"
#include "codesign.h"
#include "net_xnu.h"
#include "darwin_fsevents.h"

extern char darwin_sandbox_sentinel[16];	/* syscalls_sysctl.c */
extern char darwin_bootsession_uuid[37];	/* syscalls_sysctl.c */
#include "iosurface.h"
#include "mach_suspend.h"

MALLOC_DEFINE(M_DARWIN, "darwinator", "Mach-O loader and Darwin system call layer");

int darwin_debug;
SYSCTL_NODE(_kern, OID_AUTO, darwinator, CTLFLAG_RD | CTLFLAG_MPSAFE, 0, "Darwin (Mach-O) support");
int darwin_exit_dump;
SYSCTL_INT(_kern_darwinator, OID_AUTO, exit_dump, CTLFLAG_RW, &darwin_exit_dump, 0, "a Darwin process that exits with this status (not 0) gets the stack dump of a fatal signal: where it called exit (debug aid: which code path ends a program with a status such as 69)");
SYSCTL_INT(_kern_darwinator, OID_AUTO, debug, CTLFLAG_RWTUN, &darwin_debug, 0, "1: log why a Mach-O file is refused and the system calls that are not implemented; 2: log every system call");
int darwin_stop;
SYSCTL_INT(_kern_darwinator, OID_AUTO, stop, CTLFLAG_RWTUN, &darwin_stop, 0, "debugging: a Mach-O program stops (SIGSTOP) before its first instruction, so that a debugger can attach");
int darwin_dyld;
int darwin_entitlements = 1;
SYSCTL_INT(_kern_darwinator, OID_AUTO, entitlements, CTLFLAG_RWTUN, &darwin_entitlements, 0, "1 (the default): csops reports the code signature of the executable as XNU does for an ad-hoc signed program: the entitlements (ops 7 XML, 16 DER; none in the signature: success with nothing copied), status flags (0), the whole signature (10), identity (11), team id (14), validation category (17); 0: every program is answered as an unsigned one (EINVAL), for debugging.  A program with com.apple.security.app-sandbox needs com.apple.secinitd (libsecinit)");
extern int darwin_fast_sleep_ms;
extern int darwin_realtime;
SYSCTL_INT(_kern_darwinator, OID_AUTO, realtime, CTLFLAG_RWTUN, &darwin_realtime, 0, "1: a thread that asks for THREAD_TIME_CONSTRAINT_POLICY runs in the real-time class");
SYSCTL_INT(_kern_darwinator, OID_AUTO, fast_sleep_ms, CTLFLAG_RW, &darwin_fast_sleep_ms, 0, "sleep(3) of 1..5 s lasts only this many ms (0: off, the default and the Mac behaviour)");
SYSCTL_INT(_kern_darwinator, OID_AUTO, dyld, CTLFLAG_RWTUN, &darwin_dyld, 0, "run a dynamic Mach-O program with the dyld that its load commands name (/usr/lib/dyld of a Mac)");

struct sysentvec darwin_sysvec;
static void (*native_set_syscall_retval)(struct thread *, int);
static int (*native_fixup)(uintptr_t *, struct image_params *);
static void (*native_setregs)(struct thread *, struct image_params *, uintptr_t);

/* the stack of a program that starts in dyld: [mach_header of the program] [argc] [argv ... 0] [envp ... 0] [apple ... 0] */
static int
darwin_fixup(uintptr_t *stack_base, struct image_params *imgp)
{
	int error = native_fixup(stack_base, imgp);		/* pushes argc */

	if (error == 0 && imgp->auxargs != NULL) {
		struct darwin_auxargs *aa = imgp->auxargs;
		uint64_t *base = (uint64_t *)*stack_base;

		base--;
		if (suword(base, (long)aa->mh) != 0)
			return (EFAULT);
		*stack_base = (uintptr_t)base;
	}
	return (error);
}

/* the "apple" vector, after the environment: pointers into the string area of the stack */
static int
darwin_copyout_auxargs(struct image_params *imgp, uintptr_t base)
{
	struct darwin_auxargs *aa = imgp->auxargs;
	long first;
	int i;

	if (aa == NULL)
		return (0);
	first = fuword(imgp->argv);				/* the user address of argv[0]: the start of the string area */
	if (first == -1)
		return (EFAULT);
	for (i = 0; i < aa->n; i++)
		if (suword((void *)(base + i * sizeof(long)), first + aa->off[i]) != 0)
			return (EFAULT);
	if (suword((void *)(base + aa->n * sizeof(long)), 0) != 0)
		return (EFAULT);
	return (0);
}

static void
darwin_setregs(struct thread *td, struct image_params *imgp, uintptr_t stack)
{
	native_setregs(td, imgp, stack);
#if defined(__amd64__)
	if (imgp->auxargs != NULL)
		td->td_frame->tf_rsp = stack;			/* dyld expects the stack pointer on the mach_header, as it is */
	darwin_bus_catch(td->td_proc);
	darwin_exc_rearm(td->td_proc);
#endif
}

/* the results of a call are FreeBSD's; the errno numbers are translated to Darwin's before they reach the registers */
static void
darwin_set_syscall_retval(struct thread *td, int error)
{
	if (darwin_debug >= 3 && (error == ENOENT || error == ENOTDIR) && td->td_proc->p_sysent == &darwin_sysvec) {	/* the files that a program looks for and that are not there */
		char path[200] = "";
		size_t done;
		unsigned c = td->td_sa.original_code & 0xffffff;
		void *pp = (void *)td->td_sa.args[(c == 463 || c == 470) ? 1 : 0];

		if ((td->td_sa.original_code >> 24) == 2 && (c == 5 || c == 33 || c == 338 || c == 340 || c == 398 || c == 274 || c == 463 || c == 470 || c == 58 || c == 190 || c == 191 || c == 462 || c == 461 || c == 220 || c == 344 || c == 345 || c == 33))
			(void)copyinstr(pp, path, sizeof(path), &done);
		if (path[0] != 0)
			printf("darwinator: %s[%d]: %s %u %s\n", td->td_proc->p_comm, td->td_proc->p_pid, error == ENOENT ? "ENOENT" : "ENOTDIR", c, path);
	}
	if (darwin_debug >= 3 && error > 0 && error != ENOENT && error != ENOTDIR && error != EAGAIN && td->td_proc->p_sysent == &darwin_sysvec)	/* the calls that fail for another reason: which call, which FreeBSD errno */
		printf("darwinator: %s[%d]: syscall %#x (%s) failed, errno %d\n", td->td_proc->p_comm, td->td_proc->p_pid, td->td_sa.original_code, td->td_sa.code < (u_int)darwin_nsyscalls && darwin_syscallnames[td->td_sa.code] != NULL ? darwin_syscallnames[td->td_sa.code] : "?", error);
	native_set_syscall_retval(td, error > 0 ? darwin_errno(error) : error);
}

static const struct execsw macho_execsw = {
	.ex_imgact = macho_imgact,
	.ex_name = "Mach-O",
};

/*
 * The system call vector of a Darwin process is the one of a native process (the same registers, the same
 * stack, the same signal trampoline page) with the table, the argument fetching and the names replaced.
 * It is copied from init because the native vector is not exported on every architecture.
 *
 * NOT at load time: when the boot loader preloads the module (darwinator_load="YES"), its load event runs in
 * the middle of the boot.  init has not run /sbin/init yet (its p_sysent is null_sysvec, whose function
 * pointers are NULL: the first exec of a Mach-O file jumped to address 0), the other CPUs are not started
 * and the clock is not the final one.  So everything that needs a running system is done once, before the
 * first Mach-O file is executed: by then init has certainly run, whoever execs descends from it.
 */
static struct sx darwin_runtime_sx;
SX_SYSINIT(darwin_runtime, &darwin_runtime_sx, "darwin runtime init");
static u_int darwin_runtime_ready;

static void
darwin_sysvec_init(struct sysentvec *native)
{
	darwin_sysvec = *native;
	darwin_sysvec.sv_name = "Darwin Mach-O";
	darwin_sysvec.sv_size = darwin_nsyscalls;
	darwin_sysvec.sv_table = darwin_sysent;
	darwin_sysvec.sv_syscallnames = darwin_syscallnames;
	darwin_sysvec.sv_fetch_syscall_args = darwin_fetch_syscall_args;
	native_set_syscall_retval = native->sv_set_syscall_retval;
	darwin_sysvec.sv_set_syscall_retval = darwin_set_syscall_retval;
	darwin_sysvec.sv_flags = (native->sv_flags & ~(SV_ABI_MASK | SV_SIGSYS)) | SV_ABI_UNDEF;
	native_fixup = native->sv_fixup;
	darwin_sysvec.sv_fixup = darwin_fixup;
	darwin_sysvec.sv_copyout_auxargs = darwin_copyout_auxargs;
	native_setregs = native->sv_setregs;
	darwin_sysvec.sv_setregs = darwin_setregs;
	darwin_sigframe_init(&darwin_sysvec);
	darwin_stack_init(&darwin_sysvec);
	darwin_sysvec.sv_coredump = NULL;	/* a core file written with the ELF layout would be wrong */
}

/*
 * A Mach-O file as process 1 (launchd, as on a Mac): init has no vector of its own yet, so the native one is taken
 * from the kernel by name.  amd64 exports it (one per page table depth); arm64 keeps it static.
 */
#if defined(__amd64__)
extern struct sysentvec elf64_freebsd_sysvec_la48, elf64_freebsd_sysvec_la57;
extern int la57;
#define	DARWIN_KERNEL_SYSVEC	(la57 ? &elf64_freebsd_sysvec_la57 : &elf64_freebsd_sysvec_la48)
#else
#define	DARWIN_KERNEL_SYSVEC	NULL
#endif

/* called by the image activator for every Mach-O file, before it uses darwin_sysvec */
int
darwin_runtime_init(void)
{
	struct sysentvec *native;
	int error = 0;

	if (atomic_load_acq_int(&darwin_runtime_ready) != 0)
		return (0);
	sx_xlock(&darwin_runtime_sx);
	if (darwin_runtime_ready == 0) {
		native = initproc->p_sysent;
		if (native->sv_table == NULL)	/* a Mach-O file as the very first program */
			native = DARWIN_KERNEL_SYSVEC;
		if (native == NULL) {
			printf("darwinator: init has no system call vector yet, Mach-O files cannot run\n");
			error = ENOEXEC;
		} else {
			darwin_sysvec_init(native);
			darwin_commpage_init();		/* the clock and the number of CPUs */
			darwin_cpu_number_init();	/* every CPU, also those started after a preload */
			nxnu_scope_init();		/* scoped routes (net_xnu_scope.c): a preload is before the routing tables */
			atomic_store_rel_int(&darwin_runtime_ready, 1);
		}
	}
	sx_xunlock(&darwin_runtime_sx);
	return (error);
}

static bool
darwin_in_use(void)
{
	struct proc *p;
	bool busy = false;

	sx_slock(&allproc_lock);
	FOREACH_PROC_IN_SYSTEM(p) {
		if (p->p_sysent == &darwin_sysvec) {
			busy = true;
			break;
		}
	}
	sx_sunlock(&allproc_lock);
	return (busy);
}

static int
darwinator_modevent(module_t mod, int type, void *data)
{
	int error = 0;

	switch (type) {
	case MOD_LOAD:
		snprintf(darwin_sandbox_sentinel, sizeof(darwin_sandbox_sentinel), ".sb-%08x", arc4random());
		{
			uint8_t u[16];

			arc4rand(u, sizeof(u), 0);
			u[6] = (u[6] & 0x0f) | 0x40;	/* version 4, RFC 4122 variant */
			u[8] = (u[8] & 0x3f) | 0x80;
			snprintf(darwin_bootsession_uuid, sizeof(darwin_bootsession_uuid), "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
			    u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
		}
		darwin_syscalls_init();		/* the table; the vector is made at the first exec (darwin_runtime_init) */
		darwin_mach_init();
		darwin_susp_init();
		darwin_sigmask_init();
		darwin_memorystatus_init();
		darwin_cs_init();
		iosurface_dev_init();
		darwin_voltime_init();
		error = exec_register(&macho_execsw);
		if (error == 0) {
			nxnu_names_init();		/* en0, en1 ... (net_xnu_names.c) */
			printf("darwinator: Mach-O executables enabled (%s)\n",
			    "Darwin Mach-O");
		}
		break;
	case MOD_UNLOAD:
		if (darwin_in_use())
			return (EBUSY);
		if (darwin_fsevents_fini() != 0)
			return (EBUSY);
		error = exec_unregister(&macho_execsw);
		if (error == 0) {
			nxnu_names_fini();
			nxnu_scope_fini();
			nxnu_necpattr_fini();
			nxnu_net_fini();
			nxnu_agent_fini();
			necp_policy_fini();
			darwin_cpu_number_fini();
			darwin_commpage_fini();
			iosurface_dev_fini();
			darwin_voltime_fini();
			darwin_mach_fini();
			darwin_memorystatus_fini();
			darwin_sigmask_fini();
			darwin_susp_fini();
			darwin_cs_fini();
			darwin_macpol_unload();
			darwin_dyld_syscalls_fini();
		}
		break;
	default:
		error = EOPNOTSUPP;
		break;
	}
	return (error);
}

static moduledata_t darwinator_mod = {
	"darwinator",
	darwinator_modevent,
	NULL
};
DECLARE_MODULE(darwinator, darwinator_mod, SI_SUB_EXEC, SI_ORDER_ANY);
MODULE_VERSION(darwinator, 1);
MODULE_DEPEND(darwinator, sem, 1, 1, 1);
FEATURE(darwinator, "Mach-O executables");
