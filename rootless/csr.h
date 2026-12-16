/*
 * System Integrity Protection configuration bits, with the names and values of
 * macOS (xnu bsd/sys/csr.h; only the numbers are an interface, this file is ours).
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef PEAROS_ROOTLESS_CSR_H
#define PEAROS_ROOTLESS_CSR_H

#define	CSR_ALLOW_UNTRUSTED_KEXTS		0x0001
#define	CSR_ALLOW_UNRESTRICTED_FS		0x0002
#define	CSR_ALLOW_TASK_FOR_PID			0x0004
#define	CSR_ALLOW_KERNEL_DEBUGGER		0x0008
#define	CSR_ALLOW_APPLE_INTERNAL		0x0010
#define	CSR_ALLOW_UNRESTRICTED_DTRACE		0x0020
#define	CSR_ALLOW_UNRESTRICTED_NVRAM		0x0040
#define	CSR_ALLOW_DEVICE_CONFIGURATION		0x0080
#define	CSR_ALLOW_ANY_RECOVERY_OS		0x0100
#define	CSR_VALID_FLAGS				0x1fff
/* what "csrutil disable" stores on a Mac that is not an Apple internal unit */
#define	CSR_DISABLE_VALUE			0x006f

#define	CSR_SYSCALL_CHECK			0
#define	CSR_SYSCALL_GET_ACTIVE_CONFIG		1

#define	ROOTLESS_SYSCTL_CONFIG		"security.mac.rootless.active_config"
/* extended attributes, all in the "system" namespace */
#define	ROOTLESS_XATTR			"com.apple.rootless"		/* protected; the value is the label of rootless.conf */
#define	ROOTLESS_XATTR_SUNLNK		"com.apple.rootless.sunlnk"	/* may not be renamed or removed */
#define	ROOTLESS_XATTR_ENTITLEMENTS	"com.apple.rootless.entitlements" /* of an executable, separated by spaces */

#endif
