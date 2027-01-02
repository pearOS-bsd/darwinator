# darwinator: FreeBSD kernel module that runs Mach-O executables (arm64 and amd64).
#   make SYSDIR=/usr/src/sys        (SYSDIR defaults to /usr/src/sys)
.PATH: ${.CURDIR}/src

KMOD=	darwinator
SRCS=	darwinator.c macho.c syscalls.c syscalls_more.c syscalls_event.c syscalls_posix.c syscalls_sync.c syscalls_workq.c syscalls_compat.c acl.c syscalls_necp.c syscalls_necp_policy.c syscalls_necp_domain.c net_xnu_agent.c syscalls_proc.c syscalls_spawn.c syscalls_sem.c syscalls_misc.c syscalls_admin.c rootless.c macpolicy.c sandbox_ext.c sandbox.c sb_eval.c syscalls_dyld.c fsevents.c volume_times.c syscalls_sysvipc.c syscalls_sysctl.c syscalls_fcntl.c syscalls_apfs.c syscalls_prealloc.c darwin_cpuid.c mach_ipc.c mach_suspend.c mach_state.c mach_info.c darwin_stats.c syscalls_procinfo.c iokit_methods.c nspace.c iosurface.c applekeystore.c codesign.c coretrust.c net_xnu_route.c net_xnu_bpf.c net_xnu_ioctl.c net_xnu_sockopt.c net_xnu_rtsock.c net_xnu_kev.c net_xnu_ioreg.c ioreg.c net_xnu_names.c net_xnu_scope.c net_xnu_necpattr.c net_xnu_utun.c memorystatus.c darwin_${MACHINE_CPUARCH}.c
# SHA-1/256/384 are in the kernel (crypto/sha1.c, sha256c.c, sha512c.c)
SRCS+=	vnode_if.h device_if.h bus_if.h

# what drivers link against (darwinator_uc.h)
EXPORT_SYMS=	darwinator_uc_register darwinator_uc_unregister

.include <bsd.kmod.mk>
