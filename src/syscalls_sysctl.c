/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * sysctl and sysctlbyname of Darwin: the names of a Mac that programs ask for (kern.*, hw.*, machdep.*, vm.*), with XNU's numbers where a
 * program can hardcode them (sys/sysctl.h), XNU's types and sizes, and XNU's behaviour with a short buffer.  net.* is net_xnu_route.c,
 * vfs.nspace.* nspace.c, kern.sysv.ipcs.* syscalls_sysvipc.c, KERN_PROC and KERN_PROCARGS2 syscalls_proc.c.  user.* is libc's (no name in
 * the kernel of a Mac either).  The values and sizes were read on macOS 26.7.2 (tests/c/sysctlfcntl.c runs on both).
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/jail.h>
#include <sys/ucred.h>
#include <sys/kernel.h>
#include <sys/libkern.h>
#include <sys/md5.h>
#include <sys/proc.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/smp.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/filedesc.h>
#include <sys/vmmeter.h>
#include <sys/vnode.h>
#include <net/vnet.h>
#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/swap_pager.h>
#ifdef __amd64__
#include <machine/clock.h>
#include <machine/cpufunc.h>
#endif

#include "darwinator.h"
#include "darwin_abi.h"
#include "darwin_cpuid.h"
#include "memorystatus.h"
#include "net_xnu.h"

#if defined(__amd64__)
#define	DARWIN_MACHINE	"x86_64"
#define	DARWIN_XNU_CONFIG	"RELEASE_X86_64"
#else
#define	DARWIN_MACHINE	"arm64"
#define	DARWIN_XNU_CONFIG	"RELEASE_ARM64_VMAPPLE"
#endif

/* The release this kernel says it is, as macOS 26.7.2 answers (uname, sysctl kern.os*): Darwin and build numbers, the macOS version of
 * /System/Library/CoreServices/SystemVersion.plist (iso/build.sh writes the same numbers).  Change them together. */
#define	DARWIN_OSRELEASE	"25.6.0"
#define	DARWIN_OSVERSION	"25G332"
#define	DARWIN_OSPRODUCTVERSION	"26.7.2"
#define	DARWIN_IOSSUPPORTVERSION "26.7"
/* The xnu of that release: kern.version is what programs parse for it ("xnu-<version>/<config>"), and uname -v prints it.  The date and the
 * numbers are the ones of the Mac's kernel; this kernel is darwinator on FreeBSD. */
#define	DARWIN_KERNEL_VERSION	"Darwin Kernel Version " DARWIN_OSRELEASE ": Mon Oct 12 00:33:09 PDT 2026; root:xnu-12377.161.15.701.48~2/" DARWIN_XNU_CONFIG
#define	DARWIN_MODEL		"VirtualMac"	/* hw.model where the firmware names no product (the platform expert of mach_ipc.c says the same) */

/* security.mac.sandbox.sentinel: the per-boot name part that libsystem_sandbox's _amkrtemp() puts in temporary file names ("<path>.sb-1892896f-XXXXXX", observed on macOS 26.7.2:
 * ".sb-" and eight hex digits).  XNU's Sandbox policy makes it at boot; here darwinator makes it when it is loaded.  Without it _amkrtemp() fails with ENOENT and every
 * atomic file write that uses it fails, e.g. the file keychain code of Security.framework (AtomicTempFile::create). */
char darwin_sandbox_sentinel[16] = ".sb-00000000";

/* kern.bootsessionuuid: one random UUID per boot, in capitals (macOS 26.7.2); here one per load of darwinator */
char darwin_bootsession_uuid[37] = "00000000-0000-0000-0000-000000000000";

/*
 * How a value answers (XNU's handlers differ, and programs see it):
 *   S_STR, S_INT, S_RAW   copied as it is (SYSCTL_OUT): a buffer that is too small is ENOMEM and nothing is copied
 *   S_NUM                 a 64 bit number through sysctl_io_number: with room for an int it is an int, or ERANGE if it does not fit
 */
enum { S_STR, S_INT, S_RAW, S_NUM };

enum {
	V_STR, V_HOSTNAME, V_BOOTTIME, V_ZERO_TIMEVAL, V_CLOCKRATE, V_UUID, V_BOOTARGS, V_CONST, V_ARGMAX, V_MAXPROC, V_MAXFILES,
	V_MAXFILESPERPROC, V_MAXPROCPERUID, V_MAXVNODES, V_SINGLEUSER, V_USRSTACK, V_MEMLEVEL, V_MEMPRESSURE, V_OSVARIANT, V_VMM,
	V_NCPU, V_NCORES, V_PACKAGES, V_MEMSIZE, V_PHYSMEM, V_USERMEM, V_PAGESIZE, V_LOADAVG, V_SWAPUSAGE, V_FREEPAGES,
	V_FREETARGET, V_TSCFREQ, V_BUSFREQ, V_MODEL, V_SECURELEVEL, V_PROCNAME, V_SWAPENABLED,
	V_FBSD,		/* a number or a string of FreeBSD's tree: str is its name there */
#ifdef __amd64__
	V_CPU_OPTIONAL, V_VBMI, V_CPUTYPE, V_CPUSUBTYPE, V_CPUFAMILY, V_L1I, V_L1D, V_L2, V_L3, V_L2SHARE, V_L3SHARE, V_CACHECONFIG, V_CACHESIZE,
	V_CPU_STR, V_CPU_U32, V_CPU_U64, V_CPU_XSAVE, V_CPU_THREADS, V_CPU_CORES,
#else
	V_CPUTYPE, V_CPUSUBTYPE,
#endif
};

static const struct darwin_sysctl {
	const char	*name;		/* NULL: only a number (a masked OID of XNU) */
	int		mib0, mib1;	/* XNU's number, or -1: one is given at load (darwin_sysctl_number), as XNU's OID_AUTO */
	int		how, value;
	const char	*str;
	uint64_t	arg;		/* V_CONST: the number; V_CPU_*: the offset in struct darwin_cpuinfo */
} darwin_sysctls[] = {
#define	STR(n, a, b, s)		{ n, a, b, S_STR, V_STR, s, 0 }
#define	CONSTI(n, a, b, c)	{ n, a, b, S_INT, V_CONST, NULL, c }
#define	CONSTQ(n, a, b, c)	{ n, a, b, S_NUM, V_CONST, NULL, c }
#define	INTV(n, a, b, v)	{ n, a, b, S_INT, v, NULL, 0 }
#define	NUMV(n, a, b, v)	{ n, a, b, S_NUM, v, NULL, 0 }
#define	RAWV(n, a, b, v)	{ n, a, b, S_RAW, v, NULL, 0 }
#define	FBSDI(n, o)		{ n, -1, -1, S_INT, V_FBSD, o, 0 }
	STR("kern.ostype", 1, 1, "Darwin"),
	STR("kern.osrelease", 1, 2, DARWIN_OSRELEASE),
	CONSTI("kern.osrevision", 1, 3, 199506),
	STR("kern.version", 1, 4, DARWIN_KERNEL_VERSION),
	STR("kern.osbuildconfig", -1, -1, "release"),
	INTV("kern.maxvnodes", 1, 5, V_MAXVNODES),
	INTV("kern.maxproc", 1, 6, V_MAXPROC),
	INTV("kern.maxfiles", 1, 7, V_MAXFILES),
	INTV("kern.argmax", 1, 8, V_ARGMAX),
	INTV("kern.securelevel", 1, 9, V_SECURELEVEL),
	RAWV("kern.hostname", 1, 10, V_HOSTNAME),
	{ "kern.hostid", 1, 11, S_INT, V_FBSD, "kern.hostid", 0 },
	RAWV("kern.clockrate", 1, 12, V_CLOCKRATE),
	CONSTI("kern.posix1version", 1, 17, 200112),
	CONSTI("kern.ngroups", 1, 18, 16),
	CONSTI("kern.job_control", 1, 19, 1),
	CONSTI("kern.saved_ids", 1, 20, 1),
	RAWV("kern.boottime", 1, 21, V_BOOTTIME),
	STR("kern.nisdomainname", 1, 22, ""),
	INTV("kern.maxfilesperproc", 1, 29, V_MAXFILESPERPROC),
	INTV("kern.maxprocperuid", 1, 30, V_MAXPROCPERUID),
	INTV("kern.usrstack", 1, 35, V_USRSTACK),
	CONSTI("kern.netboot", 1, 40, 0),
	NUMV("kern.usrstack64", 1, 59, V_USRSTACK),
	STR("kern.osversion", 1, 65, DARWIN_OSVERSION),
	CONSTI("kern.safeboot", 1, 66, 0),
	INTV("kern.singleuser", -1, -1, V_SINGLEUSER),
	FBSDI("kern.aiomax", "vfs.aio.max_aio_queue"),
	FBSDI("kern.aioprocmax", "vfs.aio.max_aio_queue_per_proc"),
	FBSDI("kern.aiothreads", "vfs.aio.max_aio_procs"),
	{ "kern.corefile", -1, -1, S_RAW, V_FBSD, "kern.corefile", 0 },
	FBSDI("kern.coredump", "kern.coredump"),
	FBSDI("kern.sugid_coredump", "kern.sugid_coredump"),
	FBSDI("kern.num_files", "kern.openfiles"),
	FBSDI("kern.num_vnodes", "vfs.numvnodes"),
	FBSDI("kern.num_tasks", "kern.maxproc"),
	FBSDI("kern.num_taskthreads", "kern.threads.max_threads_per_proc"),
	FBSDI("kern.msgbuf", "kern.msgbufsize"),
	FBSDI("kern.nbuf", "kern.nbuf"),
	FBSDI("kern.ipc.maxsockbuf", "kern.ipc.maxsockbuf"),
	FBSDI("kern.ipc.somaxconn", "kern.ipc.soacceptqueue"),
	FBSDI("kern.ipc.nmbclusters", "kern.ipc.nmbclusters"),
	RAWV("kern.procname", -1, -1, V_PROCNAME),
	INTV("vm.swap_enabled", -1, -1, V_SWAPENABLED),
	STR("kern.bootsessionuuid", -1, -1, darwin_bootsession_uuid),
	RAWV("kern.uuid", -1, -1, V_UUID),
	RAWV("kern.kernelcacheuuid", -1, -1, V_UUID),
	RAWV("kern.bootargs", -1, -1, V_BOOTARGS),
	STR("kern.osproductversion", -1, -1, DARWIN_OSPRODUCTVERSION),	/* the macOS release whose frameworks the owner's cache disk carries (SystemVersion.plist of iso/build.sh): Launch Services compares an application's minimum version with it */
	STR("kern.osproductversioncompat", -1, -1, ""),
	STR("kern.osreleasetype", -1, -1, "User"),
	STR("kern.iossupportversion", -1, -1, DARWIN_IOSSUPPORTVERSION),
	CONSTI("kern.secure_kernel", -1, -1, 0),
	CONSTI("kern.hv_support", -1, -1, 0),		/* no Hypervisor.framework */
	INTV("kern.hv_vmm_present", -1, -1, V_VMM),
	CONSTI("kern.stack_size", -1, -1, 16384),
	CONSTI("kern.willshutdown", -1, -1, 0),
	RAWV("kern.sleeptime", -1, -1, V_ZERO_TIMEVAL),
	RAWV("kern.waketime", -1, -1, V_ZERO_TIMEVAL),
	INTV("kern.memorystatus_level", -1, -1, V_MEMLEVEL),
	CONSTI("kern.memorypressure_manual_trigger", -1, -1, 0),	/* written: darwin_memorypressure_write */
	INTV("kern.memorystatus_vm_pressure_level", -1, -1, V_MEMPRESSURE),
	NUMV("kern.osvariant_status", -1, -1, V_OSVARIANT),
	STR("security.mac.sandbox.sentinel", -1, -1, darwin_sandbox_sentinel),
	CONSTI("sysctl.proc_native", -1, -1, 1),

	RAWV("vm.loadavg", 2, 2, V_LOADAVG),
	RAWV("vm.swapusage", 2, 5, V_SWAPUSAGE),
	INTV("vm.pagesize", -1, -1, V_PAGESIZE),
	CONSTI("vm.memory_pressure", -1, -1, 0),
	INTV("vm.page_free_count", -1, -1, V_FREEPAGES),
	INTV("vm.vm_page_free_target", -1, -1, V_FREETARGET),
	CONSTI("vm.page_free_wanted", -1, -1, 0),
	CONSTI("vm.page_speculative_count", -1, -1, 0),	/* FreeBSD has no speculative, purgeable or reusable pages */
	CONSTQ("vm.page_purgeable_count", -1, -1, 0),
	CONSTI("vm.page_reusable_count", -1, -1, 0),

	STR("hw.machine", 6, 1, DARWIN_MACHINE),
	RAWV("hw.model", 6, 2, V_MODEL),
	INTV("hw.ncpu", 6, 3, V_NCPU),
	CONSTI("hw.byteorder", 6, 4, 1234),
	INTV("hw.physmem", 6, 5, V_PHYSMEM),
	INTV("hw.usermem", 6, 6, V_USERMEM),
	INTV(NULL, 6, 7, V_PAGESIZE),			/* the compat numbers of hw answer an int ... */
	CONSTI("hw.epoch", 6, 10, 0),
	CONSTI("hw.vectorunit", 6, 13, 1),
	NUMV("hw.memsize", 6, 24, V_MEMSIZE),
	INTV("hw.activecpu", 6, 25, V_NCPU),
	STR("hw.target", 6, 26, ""),
	RAWV("hw.product", 6, 27, V_MODEL),
	NUMV("hw.pagesize", -1, -1, V_PAGESIZE),	/* ... their names answer 64 bits */
	NUMV("hw.pagesize32", -1, -1, V_PAGESIZE),
	NUMV("hw.memsize_usable", -1, -1, V_MEMSIZE),
	CONSTQ("hw.tbfrequency", -1, -1, 1000000000),
	CONSTI(NULL, 6, 23, 1000000000),
	INTV("hw.logicalcpu", -1, -1, V_NCPU),
	INTV("hw.logicalcpu_max", -1, -1, V_NCPU),
	INTV("hw.physicalcpu", -1, -1, V_NCORES),
	INTV("hw.physicalcpu_max", -1, -1, V_NCORES),
	CONSTI("hw.cpu64bit_capable", -1, -1, 1),
	INTV("hw.cputype", -1, -1, V_CPUTYPE),
	INTV("hw.cpusubtype", -1, -1, V_CPUSUBTYPE),
	CONSTI("hw.nperflevels", -1, -1, 1),
	STR("hw.perflevel0.name", -1, -1, "Standard"),
	INTV("hw.perflevel0.physicalcpu", -1, -1, V_NCORES),
	INTV("hw.perflevel0.physicalcpu_max", -1, -1, V_NCORES),
	INTV("hw.perflevel0.logicalcpu", -1, -1, V_NCPU),
	INTV("hw.perflevel0.logicalcpu_max", -1, -1, V_NCPU),
	INTV("hw.packages", -1, -1, V_PACKAGES),
	STR("hw.targettype", -1, -1, "Mac"),
	STR("hw.jetsam_properties_product_type", -1, -1, "Mac"),
	CONSTI("hw.engineering_sample", -1, -1, 0),
	CONSTI("hw.serialdebugmode", -1, -1, 0),
	CONSTI("hw.features.allows_security_research", -1, -1, 0),
#ifdef __amd64__
	/* from CPUID, see darwin_cpu_optional(); an Intel Mac has no hw.optional.arm64 */
#define	CPU_OPTIONAL(n)		{ "hw.optional." n, -1, -1, S_INT, V_CPU_OPTIONAL, n, 0 }
	CPU_OPTIONAL("floatingpoint"), CPU_OPTIONAL("x86_64"), CPU_OPTIONAL("mmx"), CPU_OPTIONAL("sse"), CPU_OPTIONAL("sse2"), CPU_OPTIONAL("sse3"),
	CPU_OPTIONAL("supplementalsse3"), CPU_OPTIONAL("sse4_1"), CPU_OPTIONAL("sse4_2"), CPU_OPTIONAL("aes"), CPU_OPTIONAL("rdrand"), CPU_OPTIONAL("avx1_0"),
	CPU_OPTIONAL("f16c"), CPU_OPTIONAL("fma"), CPU_OPTIONAL("enfstrg"), CPU_OPTIONAL("bmi1"), CPU_OPTIONAL("bmi2"), CPU_OPTIONAL("adx"), CPU_OPTIONAL("hle"),
	CPU_OPTIONAL("rtm"), CPU_OPTIONAL("mpx"), CPU_OPTIONAL("sgx"), CPU_OPTIONAL("avx2_0"), CPU_OPTIONAL("avx512f"), CPU_OPTIONAL("avx512cd"),
	CPU_OPTIONAL("avx512dq"), CPU_OPTIONAL("avx512ifma"), CPU_OPTIONAL("avx512bw"), CPU_OPTIONAL("avx512vl"),
	INTV("hw.optional.avx512vbmi", -1, -1, V_VBMI),
	INTV("hw.cpufamily", -1, -1, V_CPUFAMILY),
	CONSTI("hw.cpusubfamily", -1, -1, 0),
	/* the frequency of the time stamp counter; the front side bus of an Intel Mac is a 100 MHz clock */
	{ "hw.cpufrequency", -1, -1, S_RAW, V_TSCFREQ, NULL, 8 }, { "hw.cpufrequency_min", -1, -1, S_RAW, V_TSCFREQ, NULL, 8 },
	{ "hw.cpufrequency_max", -1, -1, S_RAW, V_TSCFREQ, NULL, 8 }, { NULL, 6, 15, S_RAW, V_TSCFREQ, NULL, 4 },
	NUMV("hw.busfrequency", -1, -1, V_BUSFREQ), NUMV("hw.busfrequency_min", -1, -1, V_BUSFREQ), NUMV("hw.busfrequency_max", -1, -1, V_BUSFREQ),
	INTV(NULL, 6, 14, V_BUSFREQ),
	{ "hw.cachelinesize", -1, -1, S_RAW, V_CONST, NULL, 64 }, CONSTI(NULL, 6, 16, 64),
	RAWV("hw.l1icachesize", -1, -1, V_L1I), INTV(NULL, 6, 17, V_L1I),
	RAWV("hw.l1dcachesize", -1, -1, V_L1D), INTV(NULL, 6, 18, V_L1D),
	CONSTI("hw.l2settings", 6, 19, 1), RAWV("hw.l2cachesize", -1, -1, V_L2), INTV(NULL, 6, 20, V_L2),
	CONSTI("hw.l3settings", 6, 21, 1), RAWV("hw.l3cachesize", -1, -1, V_L3), INTV(NULL, 6, 22, V_L3),
	RAWV("hw.cacheconfig", -1, -1, V_CACHECONFIG),
	RAWV("hw.cachesize", -1, -1, V_CACHESIZE),
	INTV("hw.perflevel0.l1icachesize", -1, -1, V_L1I),
	INTV("hw.perflevel0.l1dcachesize", -1, -1, V_L1D),
	INTV("hw.perflevel0.l2cachesize", -1, -1, V_L2),
	INTV("hw.perflevel0.l3cachesize", -1, -1, V_L3),
	INTV("hw.perflevel0.cpusperl2", -1, -1, V_L2SHARE),
	INTV("hw.perflevel0.cpusperl3", -1, -1, V_L3SHARE),

#define	CPUF(f)			offsetof(struct darwin_cpuinfo, f)
#define	CPU32(n, f)		{ "machdep.cpu." n, -1, -1, S_RAW, V_CPU_U32, NULL, CPUF(f) }
#define	CPU64(n, f)		{ "machdep.cpu." n, -1, -1, S_RAW, V_CPU_U64, NULL, CPUF(f) }
#define	CPUS(n, f)		{ "machdep.cpu." n, -1, -1, S_RAW, V_CPU_STR, NULL, CPUF(f) }
	CPU32("address_bits.physical", cpuid_address_bits_physical), CPU32("address_bits.virtual", cpuid_address_bits_virtual),
	CPU32("tsc_ccc.numerator", tsc_ccc_numerator), CPU32("tsc_ccc.denominator", tsc_ccc_denominator),
	CPU32("mwait.linesize_min", mwait[0]), CPU32("mwait.linesize_max", mwait[1]), CPU32("mwait.extensions", mwait[2]), CPU32("mwait.sub_Cstates", mwait[3]),
	CPU32("thermal.sensor", thermal[0]), CPU32("thermal.dynamic_acceleration", thermal[1]), CPU32("thermal.invariant_APIC_timer", thermal[2]),
	CPU32("thermal.thresholds", thermal[3]), CPU32("thermal.ACNT_MCNT", thermal[4]), CPU32("thermal.core_power_limits", thermal[5]),
	CPU32("thermal.fine_grain_clock_mod", thermal[6]), CPU32("thermal.package_thermal_intr", thermal[7]),
	CPU32("thermal.hardware_feedback", thermal[8]), CPU32("thermal.energy_policy", thermal[9]),
	{ "machdep.cpu.xsave.extended_state", -1, -1, S_RAW, V_CPU_XSAVE, NULL, CPUF(xsave[0]) },
	{ "machdep.cpu.xsave.extended_state1", -1, -1, S_RAW, V_CPU_XSAVE, NULL, CPUF(xsave[1]) },
	CPU32("arch_perf.version", arch_perf[0]), CPU32("arch_perf.number", arch_perf[1]), CPU32("arch_perf.width", arch_perf[2]),
	CPU32("arch_perf.events_number", arch_perf[3]), CPU32("arch_perf.events", arch_perf[4]), CPU32("arch_perf.fixed_number", arch_perf[5]),
	CPU32("arch_perf.fixed_width", arch_perf[6]),
	CPU32("cache.linesize", cpuid_cache_linesize), CPU32("cache.L2_associativity", cpuid_cache_L2_associativity), CPU32("cache.size", cpuid_cache_size),
	CPU32("max_basic", cpuid_max_basic), CPU32("max_ext", cpuid_max_ext), CPUS("vendor", cpuid_vendor), CPUS("brand_string", cpuid_brand_string),
	CPU32("family", cpuid_family), CPU32("model", cpuid_model), CPU32("extmodel", cpuid_extmodel), CPU32("extfamily", cpuid_extfamily),
	CPU32("stepping", cpuid_stepping), CPU64("feature_bits", cpuid_features), CPU64("leaf7_feature_bits", cpuid_leaf7_features),
	CPU32("leaf7_feature_bits_edx", cpuid_leaf7_extfeatures), CPU64("extfeature_bits", cpuid_extfeatures), CPU32("signature", cpuid_signature),
	CPU32("brand", cpuid_brand), CPUS("features", features), CPUS("leaf7_features", leaf7_features), CPUS("extfeatures", extfeatures),
	CPU32("logical_per_package", cpuid_logical_per_package), CPU32("cores_per_package", cpuid_cores_per_package),
	CPU32("microcode_version", cpuid_microcode_version), CPU32("processor_flag", cpuid_processor_flag),
	CPU32("core_count", core_count), CPU32("thread_count", thread_count),
	NUMV("machdep.tsc.frequency", -1, -1, V_TSCFREQ),
#else
	CONSTI("hw.optional.arm64", -1, -1, 1),
#endif
};

#define	DARWIN_VALUE_MAX	512

/* the value of an entry: its bytes in buf (a string may be longer: *datap) and their number */
static int
darwin_sysctl_get(struct thread *td, const struct darwin_sysctl *e, void *buf, const void **datap, size_t *sizep)
{
	union { int32_t i; uint32_t u; uint64_t q; } *v = buf;
	struct { int64_t sec; int32_t usec; int32_t pad; } *tv = buf;		/* Darwin's struct timeval */
	uint64_t n = 0, mem = ptoa((uint64_t)physmem);
	int error;
#ifdef __amd64__
	const struct darwin_cpuinfo *cpu = darwin_cpuinfo();
#endif

	*datap = buf;
	memset(buf, 0, DARWIN_VALUE_MAX);
	switch (e->value) {
	case V_STR:
		*datap = e->str;
		*sizep = strlen(e->str) + 1;
		return (0);
	case V_HOSTNAME: {
		int mib[2] = { CTL_KERN, KERN_HOSTNAME };
		size_t len = MAXHOSTNAMELEN;

		error = kernel_sysctl(td, mib, 2, buf, &len, NULL, 0, &len, 0);
		*sizep = strlen(buf) + 1;
		return (error);
	}
	case V_BOOTTIME: {
		struct timeval bt;

		getboottime(&bt);
		tv->sec = bt.tv_sec;
		tv->usec = bt.tv_usec;
	}
		/* FALLTHROUGH */
	case V_ZERO_TIMEVAL:
		*sizep = sizeof(*tv);
		return (0);
	case V_CLOCKRATE: {		/* struct clockinfo: hz, tick, tickadj, stathz, profhz (XNU's clock is 100 Hz) */
		static const int32_t clockinfo[5] = { 100, 10000, 0, 100, 100 };

		*datap = clockinfo;
		*sizep = sizeof(clockinfo);
		return (0);
	}
	case V_UUID: {			/* the UUID of this kernel image: its build id (XNU: LC_UUID), else from the version string, which has the build's date */
		uint8_t d[16];
		char id[64];
		size_t len = sizeof(id) - 1, ret = 0;
		u_int i;

		memset(id, 0, sizeof(id));
		memset(d, 0, sizeof(d));
		if (kernel_sysctlbyname(td, __DECONST(char *, "kern.build_id"), id, &len, NULL, 0, &ret, 0) == 0 && strlen(id) >= 32) {
			for (i = 0; i < 32; i++)
				d[i / 2] = (d[i / 2] << 4) | (id[i] <= '9' ? id[i] - '0' : (id[i] | 0x20) - 'a' + 10);
		} else {
			MD5_CTX ctx;

			MD5Init(&ctx);
			MD5Update(&ctx, version, strlen(version));
			MD5Final(d, &ctx);
		}
		d[6] = (d[6] & 0x0f) | 0x30;
		d[8] = (d[8] & 0x3f) | 0x80;
		snprintf(buf, DARWIN_VALUE_MAX, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		    d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]);
		*sizep = 37;
		return (0);
	}
	case V_MODEL: {			/* XNU on x86: the product name of the SMBIOS table, as the platform expert's "model" */
		char *product = kern_getenv("smbios.system.product");

		strlcpy(buf, product != NULL && product[0] != 0 ? product : DARWIN_MODEL, DARWIN_VALUE_MAX);
		if (product != NULL)
			freeenv(product);
		*sizep = strlen(buf) + 1;
		return (0);
	}
	case V_PROCNAME:
		strlcpy(buf, td->td_proc->p_comm, DARWIN_VALUE_MAX);
		*sizep = strlen(buf) + 1;
		return (0);
	case V_FBSD: {
		size_t len = DARWIN_VALUE_MAX - 1, ret = 0;
		int64_t value = 0;

		CURVNET_SET(TD_TO_VNET(td));		/* some of the handlers are of the network stack (kern.ipc.somaxconn) */
		error = kernel_sysctlbyname(td, __DECONST(char *, e->str), buf, &len, NULL, 0, &ret, 0);
		CURVNET_RESTORE();
		if (error != 0)
			return (error);
		if (e->how == S_RAW) {		/* a string */
			*sizep = strlen(buf) + 1;
			return (0);
		}
		memcpy(&value, buf, MIN(len, sizeof(value)));
		memset(buf, 0, 8);
		v->q = len == 4 ? (int64_t)(int32_t)value : value;
		*sizep = 4;
		return (0);
	}
	case V_BOOTARGS: {		/* the boot-args of the firmware's variables: the loader's variable of that name */
		char *env = kern_getenv("boot-args");

		if (env != NULL) {
			strlcpy(buf, env, DARWIN_VALUE_MAX);
			freeenv(env);
		}
		*sizep = strlen(buf) + 1;
		return (0);
	}
	case V_LOADAVG: {		/* struct loadavg { fixpt_t ldavg[3]; long fscale; }: the same layout and scale */
		struct loadavg *l = buf;

		*l = averunnable;
		*sizep = sizeof(*l);
		return (0);
	}
	case V_SWAPUSAGE: {		/* struct xsw_usage: total, available, used, page size, encrypted */
		struct { uint64_t total, avail, used; uint32_t pagesize, encrypted; } *x = buf;
		int total, used;

		swap_pager_status(&total, &used);
		x->total = ptoa((uint64_t)total);
		x->used = ptoa((uint64_t)used);
		x->avail = x->total - x->used;
		x->pagesize = PAGE_SIZE;
		*sizep = sizeof(*x);
		return (0);
	}
	case V_CONST:	n = e->arg; break;
	case V_ARGMAX:	n = 1048576; break;
	case V_MAXPROC:	n = maxproc; break;
	case V_MAXFILES: n = maxfiles; break;
	case V_MAXFILESPERPROC: n = maxfilesperproc; break;
	case V_MAXPROCPERUID: n = maxprocperuid; break;
	case V_MAXVNODES: n = desiredvnodes; break;
	case V_SINGLEUSER: n = (boothowto & RB_SINGLE) != 0; break;
	case V_USRSTACK: n = td->td_proc->p_vmspace->vm_stacktop; break;
	case V_MEMLEVEL: n = darwin_memorystatus_level(); break;
	case V_MEMPRESSURE: n = darwin_memorystatus_pressure(); break;
	/* What Apple's launchd (os_variant_init_4launchd) leaves here on a release system, in the layout of Libc's libdarwin (variant.c): two bits a check,
	 * "no" (2) for internal content, debugger, diagnostics profile, factory, ephemeral storage, BaseSystem and darwinOS, "yes" (3) for full logging;
	 * boot mode "none" (1) in bits 48-51.  Only pid 1 can work out full logging: without this word os_variant_copy_description() crashes. */
	case V_OSVARIANT: n = 0x70010000F388828AULL; break;
	case V_VMM:	n = vm_guest != VM_GUEST_NO; break;
	case V_SECURELEVEL: n = MAX(td->td_ucred->cr_prison->pr_securelevel, 0); break;	/* FreeBSD's -1 is what a Mac calls 0 */
	case V_SWAPENABLED: {
		int total, used;

		swap_pager_status(&total, &used);
		n = total > 0;
		break;
	}
	case V_NCPU:	n = mp_ncpus; break;
	case V_NCORES:	n = mp_ncores > 0 ? mp_ncores : mp_ncpus; break;
	case V_MEMSIZE:	n = mem; break;
	case V_PHYSMEM:	n = MIN(mem, 0x80000000ULL); break;	/* XNU stops at 2 GB */
	case V_USERMEM:	n = mem - ptoa((uint64_t)vm_wire_count()); break;
	case V_PAGESIZE: n = PAGE_SIZE; break;
	case V_FREEPAGES: n = vm_free_count(); break;
	case V_FREETARGET: n = vm_cnt.v_free_target; break;
#ifdef __amd64__
	case V_TSCFREQ:
		n = tsc_freq;
		break;
	case V_BUSFREQ: {		/* the reference clock: CPUID 0x16 ECX in MHz where the processor says it, else the 100 MHz of Intel's front side bus */
		u_int r[4] = { 0, 0, 0, 0 };

		if (cpu->cpuid_max_basic >= 0x16)
			cpuid_count(0x16, 0, r);
		n = ((r[2] & 0xffff) != 0 ? (r[2] & 0xffff) : 100) * 1000000ULL;
		break;
	}
	case V_PACKAGES: n = MAX(mp_ncpus / MAX(cpu->thread_count, 1), 1); break;
	case V_CPU_OPTIONAL: n = darwin_cpu_optional(e->str); break;
	case V_VBMI:	n = darwin_cpu_optional("avx512f") == 1 && (cpu->cpuid_leaf7_features & (1ULL << 33)) != 0; break;
	case V_CPUTYPE:	n = 7; break;		/* CPU_TYPE_X86, as host_info says */
	case V_CPUSUBTYPE: n = cpu->cpuid_cpu_subtype; break;
	case V_CPUFAMILY: n = cpu->cpuid_cpufamily; break;
	case V_L1I:	n = cpu->l1i; break;
	case V_L1D:	n = cpu->l1d; break;
	case V_L2:	n = cpu->l2; break;
	case V_L3:
		if (cpu->l3 == 0)
			return (EINVAL);
		n = cpu->l3;
		break;
	case V_L2SHARE:	n = cpu->l2_sharing; break;
	case V_L3SHARE:
		if (cpu->l3 == 0)
			return (EINVAL);
		n = cpu->l3_sharing;
		break;
	case V_CACHECONFIG:
	case V_CACHESIZE: {		/* ten 64 bit words: [0] the processors or the memory, then L1, L2, L3 */
		uint64_t *w = buf;

		if (e->value == V_CACHECONFIG) {
			w[0] = mp_ncpus; w[1] = cpu->l1_sharing; w[2] = cpu->l2_sharing; w[3] = cpu->l3_sharing;
		} else {
			w[0] = mem; w[1] = cpu->l1d; w[2] = cpu->l2; w[3] = cpu->l3;
		}
		*sizep = 10 * sizeof(*w);
		return (0);
	}
	case V_CPU_STR:
		*datap = (const char *)cpu + e->arg;
		*sizep = strlen(*datap) + 1;
		return (0);
	case V_CPU_U32:
	case V_CPU_U64:
	case V_CPU_XSAVE:
		*datap = (const char *)cpu + e->arg;
		*sizep = e->value == V_CPU_U32 ? 4 : e->value == V_CPU_U64 ? 8 : 16;
		return (0);
#else
	case V_PACKAGES: n = 1; break;
	case V_TSCFREQ:	n = 0; break;
	case V_BUSFREQ:	n = 0; break;
	case V_CPUTYPE:	n = 0x0100000c; break;	/* CPU_TYPE_ARM64 */
	case V_CPUSUBTYPE: n = 0; break;
#endif
	default:
		return (ENOENT);
	}
	v->q = n;
	/* S_RAW: arg is the size of a constant or of the frequency (8 if none is said); the cache sizes are 64 bit */
	if (e->how == S_INT)
		*sizep = 4;
	else if (e->how == S_RAW && e->value == V_CONST && e->arg == 0)
		*sizep = 4;
	else if (e->how == S_RAW && e->value == V_TSCFREQ)
		*sizep = e->arg;
	else
		*sizep = 8;
	return (0);
}

static int
darwin_sysctl_value(struct thread *td, const struct darwin_sysctl *e, void *uold, void *uoldlenp)
{
	char buf[DARWIN_VALUE_MAX] __aligned(8);
	const void *data;
	size_t size, have = 0, zero = 0;
	int error;

	error = darwin_sysctl_get(td, e, buf, &data, &size);
	if (error != 0 || uoldlenp == NULL)
		return (error);
	if ((error = copyin(uoldlenp, &have, sizeof(have))) != 0)
		return (error);
	if (uold != NULL) {
		if (e->how == S_NUM && have == sizeof(int)) {	/* XNU's sysctl_io_number: a caller with an int */
			int64_t big = *(const int64_t *)data;

			if (big != (int)big)
				return (ERANGE);
			size = sizeof(int);
		}
		if (have < size) {
			(void)copyout(&zero, uoldlenp, sizeof(zero));
			return (ENOMEM);
		}
		if ((error = copyout(data, uold, size)) != 0)
			return (error);
	}
	return (copyout(&size, uoldlenp, sizeof(size)));
}

#define	DARWIN_CTL_NSPACE	112	/* vfs.nspace.* (111 is net.*, net_xnu.h) */
#define	DARWIN_CTL_SYSVIPC	113	/* kern.sysv.ipcs.* */
#define	DARWIN_CTL_DEPTH	5

/*
 * The numbers of the named entries, made at load: a tree as XNU's, so that sysctlnametomib("hw") is a prefix of every hw.* number and
 * { 0, 2 } (next) walks it in order, which is how sysctl(8) lists.
 */
static struct darwin_oid {
	int	n[DARWIN_CTL_DEPTH];
	int	len;			/* 0: the entry is only a legacy number */
} darwin_oids[nitems(darwin_sysctls)];

/* the length of the first level + 1 components of a name, or 0 if it has fewer */
static size_t
darwin_name_prefix(const char *name, int level)
{
	size_t i;

	for (i = 0; ; i++)
		if (name[i] == '.' || name[i] == '\0') {
			if (level-- == 0)
				return (i);
			if (name[i] == '\0')
				return (0);
		}
}

static void
darwin_sysctl_number(void *arg __unused)
{
	static const struct { const char *name; int n; } top[] = {
		{ "sysctl", 0 }, { "kern", 1 }, { "vm", 2 }, { "hw", 6 }, { "machdep", 7 }, { "security", 103 } };
	int auto_n = 100, level;
	u_int i, j;
	size_t len;

	for (i = 0; i < nitems(darwin_sysctls); i++) {
		const char *name = darwin_sysctls[i].name;

		if (name == NULL)
			continue;
		for (level = 0; level < DARWIN_CTL_DEPTH && (len = darwin_name_prefix(name, level)) != 0; level++) {
			int number = -1;

			for (j = 0; j < i && number < 0; j++)		/* the same node as an earlier entry */
				if (darwin_oids[j].len > level && strncmp(darwin_sysctls[j].name, name, len) == 0 &&
				    (darwin_sysctls[j].name[len] == '.' || darwin_sysctls[j].name[len] == '\0'))
					number = darwin_oids[j].n[level];
			if (number < 0 && level == 0)
				for (j = 0; j < nitems(top); j++)
					if (strlen(top[j].name) == len && strncmp(top[j].name, name, len) == 0)
						number = top[j].n;
			if (number < 0 && level == 1 && name[len] == '\0')
				number = darwin_sysctls[i].mib1;	/* XNU's own number of a leaf */
			if (number < 0)
				number = auto_n++;
			darwin_oids[i].n[level] = number;
			darwin_oids[i].len = level + 1;
			if (name[len] == '\0')
				break;
		}
	}
}
SYSINIT(darwin_sysctl_number, SI_SUB_KLD, SI_ORDER_ANY, darwin_sysctl_number, NULL);

static int
darwin_sysctl_find(const char *name)
{
	u_int i;

	for (i = 0; i < nitems(darwin_sysctls); i++)
		if (darwin_sysctls[i].name != NULL && strcmp(darwin_sysctls[i].name, name) == 0)
			return (i);
	return (-1);
}

/* the entry of a number: a leaf of the tree, or one of XNU's legacy numbers */
static const struct darwin_sysctl *
darwin_sysctl_by_oid(const int *mib, u_int len)
{
	u_int i;

	for (i = 0; i < nitems(darwin_sysctls); i++) {
		if ((u_int)darwin_oids[i].len == len && memcmp(darwin_oids[i].n, mib, len * sizeof(int)) == 0)
			return (&darwin_sysctls[i]);
		if (len == 2 && darwin_sysctls[i].mib0 == mib[0] && darwin_sysctls[i].mib1 == mib[1])
			return (&darwin_sysctls[i]);
	}
	return (NULL);
}

static int
darwin_oid_cmp(const int *a, u_int alen, const int *b, u_int blen)
{
	u_int i;

	for (i = 0; i < alen && i < blen; i++)
		if (a[i] != b[i])
			return (a[i] < b[i] ? -1 : 1);
	return (alen == blen ? 0 : alen < blen ? -1 : 1);
}

static int
darwin_sysctl_out(struct darwin_args *uap, const void *data, size_t len)
{
	size_t room;
	int error;

	if (uap->a[3] == 0)
		return (0);
	if ((error = copyin((void *)uap->a[3], &room, sizeof(room))) != 0)
		return (error);
	if (uap->a[2] != 0) {
		if (room < len)
			return (ENOMEM);
		if ((error = copyout(data, (void *)uap->a[2], len)) != 0)
			return (error);
	}
	return (copyout(&len, (void *)uap->a[3], sizeof(len)));
}

static int
darwin_sysctl_oid(struct darwin_args *uap, int first, int second)
{
	int oid[2] = { first, second };

	return (darwin_sysctl_out(uap, oid, sizeof(oid)));
}

/* { 0, 2, number... }: the number of the first entry after it */
static int
darwin_sysctl_next(struct darwin_args *uap, const int *mib, u_int len)
{
	const struct darwin_oid *best = NULL;
	u_int i;

	for (i = 0; i < nitems(darwin_sysctls); i++) {
		const struct darwin_oid *o = &darwin_oids[i];

		if (o->len != 0 && darwin_oid_cmp(o->n, o->len, mib, len) > 0 &&
		    (best == NULL || darwin_oid_cmp(o->n, o->len, best->n, best->len) < 0))
			best = o;
	}
	if (best == NULL)
		return (ENOENT);
	return (darwin_sysctl_out(uap, best->n, best->len * sizeof(int)));
}

/*
 * { 0, 1, number... } the name and { 0, 4, number... } the kind and format of an entry or a node: sysctl(8) asks both before it prints.
 * The kind is CTLTYPE_* in the low four bits; the format is XNU's.
 */
static int
darwin_sysctl_info(struct thread *td, struct darwin_args *uap, int what, const int *mib, u_int len)
{
	char buf[DARWIN_VALUE_MAX] __aligned(8), node[128];
	struct { uint32_t kind; char fmt[32]; } f;
	const struct darwin_sysctl *e;
	const char *fmt = "N";
	const void *vp;
	size_t size, plen = 0;
	uint32_t type = CTLTYPE_NODE;
	u_int i;
	int error;

	e = darwin_sysctl_by_oid(mib, len);
	if (e != NULL && e->name == NULL)
		e = NULL;
	if (e == NULL) {		/* a node: the start of a longer number */
		for (i = 0; i < nitems(darwin_sysctls) && plen == 0; i++)
			if ((u_int)darwin_oids[i].len > len && memcmp(darwin_oids[i].n, mib, len * sizeof(int)) == 0)
				plen = darwin_name_prefix(darwin_sysctls[i].name, len - 1), strlcpy(node, darwin_sysctls[i].name, MIN(plen + 1, sizeof(node)));
		if (plen == 0)
			return (ENOENT);
	}
	if (what == 1) {
		const char *name = e != NULL ? e->name : node;

		return (darwin_sysctl_out(uap, name, strlen(name) + 1));
	}
	if (e != NULL) {
		error = darwin_sysctl_get(td, e, buf, &vp, &size);
		if (error != 0)
			return (error);
		switch (e->value) {
		case V_STR: case V_HOSTNAME: case V_UUID: case V_BOOTARGS: case V_MODEL: case V_PROCNAME:
			type = CTLTYPE_STRING; fmt = "A"; break;
		case V_LOADAVG:		type = CTLTYPE_OPAQUE; fmt = "S,loadavg"; break;
		case V_SWAPUSAGE:	type = CTLTYPE_OPAQUE; fmt = "S,xsw_usage"; break;
		case V_BOOTTIME: case V_ZERO_TIMEVAL: type = CTLTYPE_OPAQUE; fmt = "S,timeval"; break;
		case V_CLOCKRATE:	type = CTLTYPE_OPAQUE; fmt = "S,clockinfo"; break;
		default:
			type = size == 4 ? CTLTYPE_INT : size == 8 ? CTLTYPE_S64 : CTLTYPE_OPAQUE;
			fmt = size == 4 ? "I" : "Q";
			if (e->value == V_FBSD && e->how == S_RAW) {
				type = CTLTYPE_STRING; fmt = "A";
			}
#ifdef __amd64__
			if (e->value == V_CPU_STR) {
				type = CTLTYPE_STRING; fmt = "A";
			} else if (e->value == V_CPU_U64 || e->value == V_CPU_XSAVE) {
				type = e->value == V_CPU_U64 ? CTLTYPE_S64 : CTLTYPE_INT; fmt = "IU";
			}
#endif
		}
	}
	memset(&f, 0, sizeof(f));
	f.kind = CTLFLAG_RD | 0x00800000 /* CTLFLAG_LOCKED */ | type;
	strlcpy(f.fmt, fmt, sizeof(f.fmt));
	return (darwin_sysctl_out(uap, &f, sizeof(f.kind) + strlen(f.fmt) + 1));
}

static int
darwin_sysctl_name2oid(struct thread *td, struct darwin_args *uap)
{
	char name[128];
	size_t len = (size_t)uap->a[5], room;
	u_int j;
	int i, error;

	if (len == 0 || len >= sizeof(name))
		return (ENOENT);
	if ((error = copyin((void *)uap->a[4], name, len)) != 0)
		return (error);
	name[len] = '\0';
	if (darwin_nspace_sysctl_index(name) >= 0)	/* vfs.nspace.* (nspace.c): numbers of their own */
		return (darwin_sysctl_oid(uap, DARWIN_CTL_NSPACE, darwin_nspace_sysctl_index(name)));
	if (darwin_sysvipc_index(name) >= 0)		/* kern.sysv.ipcs.* (syscalls_sysvipc.c) */
		return (darwin_sysctl_oid(uap, DARWIN_CTL_SYSVIPC, darwin_sysvipc_index(name)));
	i = darwin_sysctl_find(name);
	if (i >= 0)
		return (darwin_sysctl_out(uap, darwin_oids[i].n, darwin_oids[i].len * sizeof(int)));
	for (j = 0; j < nitems(darwin_sysctls); j++)		/* a node: "hw", "machdep.cpu" */
		if (darwin_sysctls[j].name != NULL && strncmp(darwin_sysctls[j].name, name, len = strlen(name)) == 0 &&
		    darwin_sysctls[j].name[len] == '.') {
			int level = 0;
			const char *c;

			for (c = name; *c != '\0'; c++)
				level += *c == '.';
			return (darwin_sysctl_out(uap, darwin_oids[j].n, (level + 1) * sizeof(int)));
		}
	if (strncmp(name, "net.", 4) == 0) {	/* the routing sysctls have numbers of XNU, the rest of the tree is FreeBSD's (net_xnu_route.c) */
		int noid[CTL_MAXNAME];
		u_int noidlen = 0;

		if ((error = nxnu_sysctl_name2oid(td, name, noid, &noidlen)) != 0)
			return (error);
		if ((error = copyin((void *)uap->a[3], &room, sizeof(room))) != 0)
			return (error);
		if (room < noidlen * sizeof(int))
			return (ENOMEM);
		room = noidlen * sizeof(int);
		if ((error = copyout(noid, (void *)uap->a[2], room)) != 0)
			return (error);
		return (copyout(&room, (void *)uap->a[3], sizeof(room)));
	}
	return (ENOENT);
}

#define	MEMPRESSURE_TRIGGER	"kern.memorypressure_manual_trigger"

/* the one written by root to force a pressure level (memorystatus.c) */
static int
darwin_memorypressure_write(struct thread *td, const void *new, size_t newlen)
{
	int value;

	if (td->td_ucred->cr_uid != 0)
		return (EPERM);
	if (newlen != sizeof(value) || copyin(new, &value, sizeof(value)) != 0)
		return (EINVAL);
	return (darwin_memorypressure_trigger(value));
}

int
darwin_sysctl(struct thread *td, struct darwin_args *uap)
{
	const struct darwin_sysctl *e;
	int mib[CTL_MAXNAME], error;
	u_int namelen = (u_int)uap->a[1], i;

	if (namelen < 2 || namelen > CTL_MAXNAME)
		return (ENOENT);
	for (i = 0; i < nitems(mib); i++)
		mib[i] = -1;
	error = copyin((void *)uap->a[0], mib, namelen * sizeof(int));
	if (error != 0)
		return (error);
	if (mib[0] == 1 && mib[1] == 14)		/* CTL_KERN, KERN_PROC */
		return (darwin_sysctl_proc(td, mib, namelen, (void *)uap->a[2], (void *)uap->a[3], uap->a[4] != 0 && uap->a[5] != 0));
	if (mib[0] == 1 && mib[1] == 49 && namelen == 3)	/* KERN_PROCARGS2 */
		return (darwin_sysctl_procargs2(td, mib[2], (void *)uap->a[2], (void *)uap->a[3]));
	/* name to number (sysctlnametomib: what the sysctlbyname of libc does first).  The name arrives as the "new" value, so this comes before the check for writes: with the order the other way
	 * round every sysctlbyname of a Mac program failed with EPERM (tests/c/sysctlname.c).  Every name and node has a number (darwin_sysctl_number). */
	if (mib[0] == 0 && mib[1] == 3 && namelen == 2)
		return (darwin_sysctl_name2oid(td, uap));
	if (mib[0] == 0 && mib[1] == 2)
		return (darwin_sysctl_next(uap, mib + 2, namelen - 2));
	if (mib[0] == 0 && (mib[1] == 1 || mib[1] == 4) && namelen > 2)
		return (darwin_sysctl_info(td, uap, mib[1], mib + 2, namelen - 2));
	if (mib[0] == CTL_NET || mib[0] == NXNU_CTL_NET_NAMED)	/* net.*: net_xnu_route.c */
		return (nxnu_net_sysctl(td, mib, namelen, (void *)uap->a[2], (void *)uap->a[3], (void *)uap->a[4], (size_t)uap->a[5]));
	if (mib[0] == CTL_KERN && mib[1] == KERN_HOSTNAME && namelen == 2 && uap->a[4] != 0 && uap->a[5] != 0) {
		/* sethostname(3): the one value of the table that is written (configd's set-hostname.c); the kernel checks the privilege */
		char hostname[MAXHOSTNAMELEN];
		int hmib[2] = { CTL_KERN, KERN_HOSTNAME };

		if (uap->a[5] >= sizeof(hostname))
			return (EINVAL);
		if ((error = copyin((void *)uap->a[4], hostname, uap->a[5])) != 0)
			return (error);
		return (kernel_sysctl(td, hmib, 2, NULL, NULL, hostname, uap->a[5], NULL, 0));
	}
	if (mib[0] == DARWIN_CTL_NSPACE && namelen == 2)
		return (darwin_nspace_sysctl(td, mib[1], (void *)uap->a[2], (size_t *)uap->a[3], (const void *)uap->a[4], (size_t)uap->a[5]));
	if (mib[0] == DARWIN_CTL_SYSVIPC && namelen == 2)	/* the "new" value is the command, not a write */
		return (darwin_sysvipc_sysctl(td, mib[1], (void *)uap->a[2], (size_t *)uap->a[3], (const void *)uap->a[4], (size_t)uap->a[5]));
	e = darwin_sysctl_by_oid(mib, namelen);
	if (uap->a[4] != 0 && uap->a[5] != 0) {
		if (e != NULL && strcmp(e->name, MEMPRESSURE_TRIGGER) == 0)	/* libc's sysctlbyname writes by number */
			return (darwin_memorypressure_write(td, (const void *)uap->a[4], (size_t)uap->a[5]));
		return (EPERM);			/* read-only */
	}
	if (e != NULL)
		return (darwin_sysctl_value(td, e, (void *)uap->a[2], (void *)uap->a[3]));
	return (ENOENT);
}

int
darwin_sysctlbyname(struct thread *td, struct darwin_args *uap)
{
	char name[128];
	size_t len = (size_t)uap->a[1];
	int error, i;

	if (len == 0 || len >= sizeof(name))
		return (ENOENT);
	error = copyin((void *)uap->a[0], name, len);
	if (error != 0)
		return (error);
	name[len] = '\0';
	if (strncmp(name, "net.", 4) == 0) {	/* the routing sysctls and the tree of FreeBSD (net_xnu_route.c) */
		bool handled;

		error = nxnu_sysctlbyname(td, name, (void *)uap->a[2], (void *)uap->a[3], (void *)uap->a[4], (size_t)uap->a[5], &handled);
		if (handled)
			return (error);
	}
	if (darwin_sysvipc_index(name) >= 0)
		return (darwin_sysvipc_sysctl(td, darwin_sysvipc_index(name), (void *)uap->a[2], (size_t *)uap->a[3], (const void *)uap->a[4], (size_t)uap->a[5]));
	if (darwin_nspace_sysctl_index(name) >= 0)
		return (darwin_nspace_sysctl(td, darwin_nspace_sysctl_index(name), (void *)uap->a[2], (size_t *)uap->a[3], (const void *)uap->a[4], (size_t)uap->a[5]));
	if (uap->a[4] != 0 && uap->a[5] != 0) {
		if (strcmp(name, MEMPRESSURE_TRIGGER) == 0)
			return (darwin_memorypressure_write(td, (const void *)uap->a[4], (size_t)uap->a[5]));
		if (strncmp(name, "kern.wq_", 8) == 0)	/* the limits of the workqueue (libdispatch sets kern.wq_limit_cooperative_threads at its start): accepted, there is no workqueue to limit */
			return (0);
		return (EPERM);
	}
	i = darwin_sysctl_find(name);
	if (i < 0)
		return (ENOENT);
	return (darwin_sysctl_value(td, &darwin_sysctls[i], (void *)uap->a[2], (void *)uap->a[3]));
}
