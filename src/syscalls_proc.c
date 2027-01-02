/*
 * Process information in Darwin's layouts (the offsets were read on a real Mac, tools/macprobe): sysctl KERN_PROC (kinfo_proc, 648 bytes: extern_proc 296 + eproc 352),
 * sysctl KERN_PROCARGS2.  The proc_info call that libproc is made of is in syscalls_procinfo.c.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/resourcevar.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/ucred.h>
#include <sys/jail.h>
#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <bsm/audit_kevents.h>

#include "darwinator.h"

#define	DKP_SIZE	648
#define	DKP_EPROC	296

static void put16(char *b, int off, uint16_t v) { memcpy(b + off, &v, 2); }
static void put32(char *b, int off, uint32_t v) { memcpy(b + off, &v, 4); }
static void put64(char *b, int off, uint64_t v) { memcpy(b + off, &v, 8); }

static int
darwin_p_stat(struct proc *p)
{
	if (p->p_state == PRS_NEW)
		return (1);			/* SIDL */
	if (p->p_state == PRS_ZOMBIE)
		return (5);			/* SZOMB */
	if (P_SHOULDSTOP(p))
		return (4);			/* SSTOP */
	return (2);				/* SRUN */
}

/* the process is locked */
static void
fill_kinfo(struct proc *p, char *b)
{
	struct ucred *cr = p->p_ucred;
	struct pgrp *pg = p->p_pgrp;
	int i, n;

	memset(b, 0, DKP_SIZE);
	if (p->p_stats != NULL) {
		struct timeval start = p->p_stats->p_start, bt;		/* FreeBSD counts from boot */

		getboottime(&bt);
		timevaladd(&start, &bt);
		put64(b, 0, (uint64_t)start.tv_sec);
		put32(b, 8, (uint32_t)start.tv_usec);
	}
	put32(b, 32, 0x4 | ((p->p_flag & P_CONTROLT) ? 0x2 : 0));	/* P_LP64, P_CONTROLT */
	b[36] = (char)darwin_p_stat(p);
	put32(b, 40, (uint32_t)p->p_pid);
	put32(b, 44, (uint32_t)(p->p_pptr != NULL ? p->p_pptr->p_pid : 0));
	b[240] = 0; b[242] = (char)p->p_nice;
	strlcpy(b + 243, p->p_comm, 17);
	put16(b, 280, (uint16_t)p->p_xsig);
	/* eproc */
	put32(b, DKP_EPROC + 264, (uint32_t)(p->p_pptr != NULL ? p->p_pptr->p_pid : 0));
	put32(b, DKP_EPROC + 268, (uint32_t)(pg != NULL ? pg->pg_id : 0));
	put32(b, DKP_EPROC + 276, 0xffffffffu);			/* e_tdev: NODEV */
	put32(b, DKP_EPROC + 280, (uint32_t)(pg != NULL ? pg->pg_id : 0));
	if (cr != NULL) {
		put32(b, DKP_EPROC + 16 + 80, cr->cr_ruid);		/* e_pcred.p_ruid */
		put32(b, DKP_EPROC + 16 + 84, cr->cr_svuid);
		put32(b, DKP_EPROC + 16 + 88, cr->cr_rgid);
		put32(b, DKP_EPROC + 16 + 92, cr->cr_svgid);
		put32(b, DKP_EPROC + 120 + 0, 1);			/* e_ucred.cr_ref */
		put32(b, DKP_EPROC + 120 + 4, cr->cr_uid);
		n = MIN(cr->cr_ngroups, 16);
		put16(b, DKP_EPROC + 120 + 8, (uint16_t)n);
		for (i = 0; i < n; i++)
			put32(b, DKP_EPROC + 120 + 12 + 4 * i, cr->cr_groups[i]);
	}
}

struct kproc_list {
	char	*buf;
	int	n, cap;
};

/* gathers the processes that match (what, arg): ALL 0, PID 1, PGRP 2, TTY 4, UID 5, RUID 6 */
static int
collect_procs(struct thread *td, int what, int arg, struct kproc_list *l)
{
	struct proc *p;

	sx_slock(&allproc_lock);
	FOREACH_PROC_IN_SYSTEM(p) {
		bool ok = false;

		PROC_LOCK(p);
		if (p->p_state != PRS_NEW && p_cansee(td, p) == 0) {
			switch (what) {
			case 0: ok = true; break;
			case 1: ok = p->p_pid == arg; break;
			case 2: ok = p->p_pgrp != NULL && p->p_pgrp->pg_id == arg; break;
			case 5: ok = p->p_ucred != NULL && p->p_ucred->cr_uid == (uid_t)arg; break;
			case 6: ok = p->p_ucred != NULL && p->p_ucred->cr_ruid == (uid_t)arg; break;
			default: break;
			}
		}
		if (ok && l->n < l->cap) {
			fill_kinfo(p, l->buf + (size_t)l->n * DKP_SIZE);
			l->n++;
		}
		PROC_UNLOCK(p);
	}
	sx_sunlock(&allproc_lock);
	return (0);
}

int
darwin_sysctl_proc(struct thread *td, int *mib, u_int namelen, void *old, void *uoldlenp, bool writing)
{
	struct kproc_list l;
	size_t have = 0, need;
	int error, what, arg = 0;

	if (writing)
		return (EPERM);
	if (namelen < 3)
		return (ENOENT);
	what = mib[2];
	if (what != 0 && namelen < 4)
		return (EINVAL);
	if (what != 0)
		arg = mib[3];
	if (what == 3 || what > 6)
		return (EINVAL);
	if (uoldlenp != NULL && (error = copyin(uoldlenp, &have, sizeof(have))) != 0)
		return (error);
	l.cap = old == NULL ? 4096 : (int)MIN((size_t)(have / DKP_SIZE) + 1, 4096);
	l.n = 0;
	l.buf = malloc((size_t)l.cap * DKP_SIZE, M_DARWIN, M_WAITOK);
	collect_procs(td, what, arg, &l);
	need = (size_t)l.n * DKP_SIZE;
	if (old == NULL) {
		need += 5 * DKP_SIZE;			/* room for the processes that start meanwhile: ps asks twice */
		error = uoldlenp != NULL ? copyout(&need, uoldlenp, sizeof(need)) : 0;
	} else if (have < need) {
		size_t fit = (have / DKP_SIZE) * DKP_SIZE;

		error = copyout(l.buf, old, fit);
		if (error == 0 && uoldlenp != NULL)
			error = copyout(&fit, uoldlenp, sizeof(fit));
		if (error == 0)
			error = ENOMEM;
	} else {
		error = copyout(l.buf, old, need);
		if (error == 0 && uoldlenp != NULL)
			error = copyout(&need, uoldlenp, sizeof(need));
	}
	free(l.buf, M_DARWIN);
	return (error);
}

/* KERN_PROCARGS2: argc (int), the path of the executable, NULs, argv; the environment is not given */
int
darwin_sysctl_procargs2(struct thread *td, int pid, void *old, void *uoldlenp)
{
	struct proc *p;
	char *args, *path, *out;
	size_t have = 0, alen = 0, plen = 0, o = 0;
	int mib[4], argc = 0, error;
	size_t i;

	if (uoldlenp != NULL && (error = copyin(uoldlenp, &have, sizeof(have))) != 0)
		return (error);
	if ((p = pfind(pid)) == NULL)
		return (ESRCH);
	error = p_cansee(td, p);
	PROC_UNLOCK(p);
	if (error != 0)
		return (ESRCH);
	args = malloc(ARG_MAX, M_DARWIN, M_WAITOK | M_ZERO);
	path = malloc(MAXPATHLEN, M_DARWIN, M_WAITOK | M_ZERO);
	mib[0] = CTL_KERN; mib[1] = KERN_PROC; mib[2] = KERN_PROC_ARGS; mib[3] = pid;
	alen = ARG_MAX;
	if (kernel_sysctl(td, mib, 4, args, &alen, NULL, 0, &alen, 0) != 0)
		alen = 0;
	mib[2] = KERN_PROC_PATHNAME;
	plen = MAXPATHLEN;
	if (kernel_sysctl(td, mib, 4, path, &plen, NULL, 0, &plen, 0) != 0 || plen == 0)
		strlcpy(path, "?", MAXPATHLEN);
	for (i = 0; i < alen; i++)
		if (args[i] == '\0')
			argc++;
	out = malloc(4 + strlen(path) + 1 + 4 + alen + 1, M_DARWIN, M_WAITOK | M_ZERO);
	memcpy(out, &argc, 4); o = 4;
	memcpy(out + o, path, strlen(path) + 1); o += strlen(path) + 1;
	o = roundup2(o, 4);			/* the Mac pads the path with NULs */
	memcpy(out + o, args, alen); o += alen;
	if (old == NULL)
		error = uoldlenp != NULL ? copyout(&o, uoldlenp, sizeof(o)) : 0;
	else {
		size_t n = MIN(o, have);

		error = copyout(out, old, n);
		if (error == 0 && uoldlenp != NULL)
			error = copyout(&n, uoldlenp, sizeof(n));
		if (error == 0 && n < o)
			error = ENOMEM;
	}
	free(out, M_DARWIN); free(path, M_DARWIN); free(args, M_DARWIN);
	return (error);
}

void
darwin_proc_syscalls_init(void)
{
	darwin_procinfo_syscalls_init();
}
