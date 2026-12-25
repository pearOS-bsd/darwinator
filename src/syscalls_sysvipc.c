/*
 * The sysctls of ipcs(1), kern.sysv.ipcs.{shm,sem,msg} (XNU bsd/kern/sysv_{shm,sem,msg}.c, <sys/ipcs.h>): the caller passes a struct IPCS_command as
 * the "new" value; ..._CONF copies the limits to ipcs_data, ..._ITER copies the next used entry from ipcs_cursor on, moves the cursor past it and
 * returns the command as the "old" value; ENOENT after the last entry.  Limits and objects are FreeBSD's own, in Darwin's layouts (pack(4), as
 * measured on macOS 26.7.2).
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#define	_WANT_SYSVMSG_INTERNALS
#define	_WANT_SYSVSEM_INTERNALS
#define	_WANT_SYSVSHM_INTERNALS
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>

#include "darwinator.h"

#define	D_IPCS_MAGIC	1
#define	D_IPCS_SHM_CONF	0x001
#define	D_IPCS_SHM_ITER	0x002
#define	D_IPCS_SEM_CONF	0x010
#define	D_IPCS_SEM_ITER	0x020
#define	D_IPCS_MSG_CONF	0x100
#define	D_IPCS_MSG_ITER	0x200
#define	D_ALLOC		01000		/* SEM_ALLOC; SHMSEG_ALLOCATED is 0x800 on both systems */

struct d_ipcs_command { int32_t magic, op, cursor, datalen; uint64_t data; };

#pragma pack(push, 4)
struct d_ipc_perm { uint32_t uid, gid, cuid, cgid; uint16_t mode, seq; int32_t key; };
struct d_shmid_ds { struct d_ipc_perm perm; uint64_t segsz; int32_t lpid, cpid; uint16_t nattch, pad; int64_t atime, dtime, ctime; uint64_t internal; };
struct d_semid_ds { struct d_ipc_perm perm; int32_t base; uint16_t nsems, pad; int64_t otime; int32_t pad1; int64_t ctime; int32_t pad2[5]; };
struct d_msqid_ds { struct d_ipc_perm perm; int32_t first, last; uint64_t cbytes, qnum, qbytes; int32_t lspid, lrpid; int64_t stime;
	int32_t pad1; int64_t rtime; int32_t pad2; int64_t ctime; int32_t pad3[5]; };
#pragma pack(pop)
CTASSERT(sizeof(struct d_ipc_perm) == 24);
CTASSERT(sizeof(struct d_shmid_ds) == 76);
CTASSERT(sizeof(struct d_semid_ds) == 72);
CTASSERT(sizeof(struct d_msqid_ds) == 116);

static const char *const ipcs_names[] = { "kern.sysv.ipcs.shm", "kern.sysv.ipcs.sem", "kern.sysv.ipcs.msg" };

int
darwin_sysvipc_index(const char *name)
{
	for (int i = 0; i < nitems(ipcs_names); i++)
		if (strcmp(name, ipcs_names[i]) == 0)
			return (i);
	return (-1);
}

static uint64_t
ipc_limit(struct thread *td, const char *name)
{
	uint64_t v = 0;			/* an int or a long: the low bytes (both ports are little endian) */
	size_t len = sizeof(v);

	if (kernel_sysctlbyname(td, __DECONST(char *, name), &v, &len, NULL, 0, NULL, 0) != 0)
		return (0);
	return (v);
}

static void
ipc_perm_out(struct d_ipc_perm *d, const struct ipc_perm *p)
{
	d->uid = p->uid;
	d->gid = p->gid;
	d->cuid = p->cuid;
	d->cgid = p->cgid;
	d->mode = p->mode;
	d->seq = p->seq;
	d->key = (int32_t)p->key;
}

static int
ipc_conf(struct thread *td, int which, const struct d_ipcs_command *c)
{
	static const char *const shm[] = { "kern.ipc.shmmax", "kern.ipc.shmmin", "kern.ipc.shmmni", "kern.ipc.shmseg", "kern.ipc.shmall" };
	/* XNU's seminfo begins with semmap; FreeBSD has no semaphore map, so 0 */
	static const char *const sem[] = { NULL, "kern.ipc.semmni", "kern.ipc.semmns", "kern.ipc.semmnu", "kern.ipc.semmsl",
	    "kern.ipc.semopm", "kern.ipc.semume", "kern.ipc.semusz", "kern.ipc.semvmx", "kern.ipc.semaem" };
	static const char *const msg[] = { "kern.ipc.msgmax", "kern.ipc.msgmni", "kern.ipc.msgmnb", "kern.ipc.msgtql", "kern.ipc.msgssz", "kern.ipc.msgseg" };
	union { int64_t l[5]; int32_t i[10]; } v;
	size_t size;

	memset(&v, 0, sizeof(v));
	if (which == 0) {
		for (int i = 0; i < nitems(shm); i++)
			v.l[i] = ipc_limit(td, shm[i]);
		size = sizeof(v.l);
	} else {
		const char *const *n = which == 1 ? sem : msg;
		int count = which == 1 ? nitems(sem) : nitems(msg);

		for (int i = 0; i < count; i++)
			v.i[i] = n[i] != NULL ? (int32_t)ipc_limit(td, n[i]) : 0;
		size = count * sizeof(int32_t);
	}
	if ((size_t)c->datalen != size)
		return (EINVAL);
	return (copyout(&v, (void *)c->data, size));
}

static int
ipc_iter(struct thread *td, int which, struct d_ipcs_command *c)
{
	union { struct d_shmid_ds shm; struct d_semid_ds sem; struct d_msqid_ds msg; } d;
	void *res = NULL;
	size_t sz = 0, size = 0;	/* sz: the number of slots (kern_get_*) */
	int error, i;

	/* the length must be the structure's own, as XNU answers */
	if ((size_t)c->datalen != (which == 0 ? sizeof(d.shm) : which == 1 ? sizeof(d.sem) : sizeof(d.msg)))
		return (EINVAL);
	memset(&d, 0, sizeof(d));
	i = MAX(c->cursor, 0);
	if (which == 0) {
		struct shmid_kernel *s;

		if ((error = kern_get_shmsegs(td, (struct shmid_kernel **)&res, &sz)) != 0)
			return (error);
		for (s = res; i < (int)sz && !(s[i].u.shm_perm.mode & 0x800); i++)
			;
		if (i < (int)sz) {
			ipc_perm_out(&d.shm.perm, &s[i].u.shm_perm);
			d.shm.segsz = s[i].u.shm_segsz;
			d.shm.lpid = s[i].u.shm_lpid;
			d.shm.cpid = s[i].u.shm_cpid;
			d.shm.nattch = s[i].u.shm_nattch;
			d.shm.atime = s[i].u.shm_atime;
			d.shm.dtime = s[i].u.shm_dtime;
			d.shm.ctime = s[i].u.shm_ctime;
			size = sizeof(d.shm);
		}
	} else if (which == 1) {
		struct semid_kernel *s;

		if ((error = kern_get_sema(td, (struct semid_kernel **)&res, &sz)) != 0)
			return (error);
		for (s = res; i < (int)sz && !(s[i].u.sem_perm.mode & D_ALLOC); i++)
			;
		if (i < (int)sz) {
			ipc_perm_out(&d.sem.perm, &s[i].u.sem_perm);
			d.sem.nsems = s[i].u.sem_nsems;
			d.sem.otime = s[i].u.sem_otime;
			d.sem.ctime = s[i].u.sem_ctime;
			size = sizeof(d.sem);
		}
	} else {
		struct msqid_kernel *s;

		if ((error = kern_get_msqids(td, (struct msqid_kernel **)&res, &sz)) != 0)
			return (error);
		for (s = res; i < (int)sz && s[i].u.msg_qbytes == 0; i++)
			;
		if (i < (int)sz) {
			ipc_perm_out(&d.msg.perm, &s[i].u.msg_perm);
			d.msg.cbytes = s[i].u.msg_cbytes;
			d.msg.qnum = s[i].u.msg_qnum;
			d.msg.qbytes = s[i].u.msg_qbytes;
			d.msg.lspid = s[i].u.msg_lspid;
			d.msg.lrpid = s[i].u.msg_lrpid;
			d.msg.stime = s[i].u.msg_stime;
			d.msg.rtime = s[i].u.msg_rtime;
			d.msg.ctime = s[i].u.msg_ctime;
			size = sizeof(d.msg);
		}
	}
	free(res, M_TEMP);
	if (size == 0)
		return (ENOENT);
	c->cursor = i + 1;
	return (copyout(&d, (void *)c->data, size));
}

int
darwin_sysvipc_sysctl(struct thread *td, int which, void *old, size_t *oldlenp, const void *newp, size_t newlen)
{
	struct d_ipcs_command c;
	size_t len;
	int error;

	if (which < 0 || which >= nitems(ipcs_names))
		return (ENOENT);
	if (newp == NULL || newlen != sizeof(c))
		return (EINVAL);
	if ((error = copyin(newp, &c, sizeof(c))) != 0)
		return (error);
	if (c.magic != D_IPCS_MAGIC || c.datalen < 0)
		return (EINVAL);
	if (c.op == (D_IPCS_SHM_CONF << (which * 4)))
		error = ipc_conf(td, which, &c);
	else if (c.op == (D_IPCS_SHM_ITER << (which * 4)))
		error = ipc_iter(td, which, &c);
	else
		return (EINVAL);
	if (error != 0 || old == NULL || oldlenp == NULL)
		return (error);
	if ((error = copyin(oldlenp, &len, sizeof(len))) != 0)
		return (error);
	if (c.op != (D_IPCS_SHM_ITER << (which * 4)))
		len = 0;		/* CONF answers in ipcs_data only, as XNU */
	else {
		if (len < sizeof(c))
			return (ENOMEM);
		len = sizeof(c);
		if ((error = copyout(&c, old, len)) != 0)
			return (error);
	}
	return (copyout(&len, oldlenp, sizeof(len)));
}
