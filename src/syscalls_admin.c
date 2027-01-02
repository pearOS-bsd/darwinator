/*
 * pearOS: calls of the administration tools of macOS: mount(2) and unmount(2) (mount, mount_tmpfs, umount) and
 * memorystatus_get_level(2) (memory_pressure).
 *
 * The arguments of the mount are XNU's: mount(type, directory, flags, data).  tmpfs takes the structure that /sbin/mount_tmpfs of macOS 26.7.2 passes
 * (observed in its code): {maximum pages, maximum nodes, case insensitive}.  devfs takes none.  Other types are not mounted from a Mac program yet.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/mount.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <sys/vmmeter.h>

#include "darwin_abi.h"
#include "darwinator.h"
#include "memorystatus.h"

/* the MNT_ flags that mean the same on both systems: rdonly, synchronous, noexec, nosuid, union, async, update, noatime */
#define	DARWIN_MNT_SAME		(0x1 | 0x2 | 0x4 | 0x8 | 0x20 | 0x40 | 0x10000 | 0x10000000)

struct darwin_tmpfs_args {
	uint64_t	max_pages;
	uint64_t	max_nodes;
	uint64_t	case_insensitive;
};

int
darwin_mount(struct thread *td, struct darwin_args *uap)
{
	struct darwin_tmpfs_args ta;
	struct mntarg *ma = NULL;
	char type[16];
	uint64_t flags = (u_int)uap->a[2] & DARWIN_MNT_SAME;
	int error;

	if ((error = copyinstr((const void *)uap->a[0], type, sizeof(type), NULL)) != 0)
		return (error);
	if (strcmp(type, "tmpfs") != 0 && strcmp(type, "devfs") != 0)
		return (ENODEV);	/* XNU's answer for a file system type that it does not have */
	if (strcmp(type, "tmpfs") == 0) {
		if ((error = copyin((const void *)uap->a[3], &ta, sizeof(ta))) != 0)
			return (error);
		if (ta.max_pages == 0 || ta.max_pages > physmem * 4UL)
			return (EINVAL);
		ma = mount_argf(ma, "size", "%ju", (uintmax_t)ta.max_pages * PAGE_SIZE);
		ma = mount_argf(ma, "maxfilesize", "%ju", (uintmax_t)ta.max_pages * PAGE_SIZE);
		ma = mount_argf(ma, "inodes", "%ju", (uintmax_t)MIN(ta.max_nodes, INT_MAX));
	}
	ma = mount_argf(ma, "fstype", "%s", type);
	ma = mount_arg(ma, "fspath", __DECONST(void *, (const void *)uap->a[1]), -1);	/* -1: a string of the caller */
	ma = mount_argf(ma, "from", "%s", type);
	return (kernel_mount(ma, flags));		/* the kernel checks the privilege, as for FreeBSD's mount */
}

int
darwin_unmount(struct thread *td, struct darwin_args *uap)
{
	/* MNT_FORCE is the same bit on both systems */
	struct unmount_args a = { .path = (char *)uap->a[0], .flags = (int)uap->a[1] & MNT_FORCE };

	return (sys_unmount(td, &a));
}

/* the share of the memory that can be had without paging anything out, in percent (kern.memorystatus_level) */
int
darwin_memorystatus_level(void)
{
	u_int inactive = 0;
	size_t len = sizeof(inactive), ret;
	uint64_t avail;

	(void)kernel_sysctlbyname(curthread, __DECONST(char *, "vm.stats.vm.v_inactive_count"), &inactive, &len, NULL, 0, &ret, 0);
	avail = (uint64_t)vm_free_count() + inactive;

	return ((int)MIN(100, avail * 100 / physmem));
}

/* kern.memorystatus_vm_pressure_level: 1 normal, 2 warning, 4 critical */
int
darwin_memorystatus_pressure_real(void)
{
	return (vm_page_count_severe() ? 4 : vm_page_count_min() ? 2 : 1);
}

int
darwin_memorystatus_get_level(struct thread *td, struct darwin_args *uap)
{
	int level = darwin_memorystatus_level();

	return (copyout(&level, (void *)uap->a[0], sizeof(level)));
}
