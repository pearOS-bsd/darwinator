/*
 * The evaluator of compiled sandbox profiles: the byte code that libsandbox makes on macOS 26.7.2 and Sandbox.kext runs (docs
 * development/SEATBELT.md).  Plain C with no kernel calls: darwinator and the test tool (tests/sandbox) build the same file.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef DARWINATOR_SB_EVAL_H
#define DARWINATOR_SB_EVAL_H

#ifdef _KERNEL
#include <sys/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif

#define	SB_NOPS		200		/* operations of macOS 26.7.2 */
#define	SB_PATH_MAX	1024

/* filter ids (libsandbox _filter_info) that the evaluator knows */
enum {
	SB_F_PATH = 1, SB_F_MOUNT_PATH = 2, SB_F_XATTR = 3, SB_F_IPC_NAME = 5, SB_F_GLOBAL_NAME = 6, SB_F_LOCAL_NAME = 7, SB_F_LOCAL = 8, SB_F_REMOTE = 9,
	SB_F_CONTROL_NAME = 10, SB_F_SOCK_DOMAIN = 11, SB_F_SOCK_TYPE = 12, SB_F_SOCK_PROTOCOL = 13, SB_F_TARGET = 14,
	SB_F_EXTENSION = 23, SB_F_EXTENSION_CLASS = 24, SB_F_PREFERENCE_DOMAIN = 28, SB_F_VNODE_TYPE = 29, SB_F_ENT_LOAD = 30,
	SB_F_ENT_BOOL = 31, SB_F_ENT_STRING = 32, SB_F_SYSCTL_NAME = 38, SB_F_PROCESS_PATH = 39, SB_F_XPC_SERVICE_NAME = 50,
	SB_F_SIGNING_ID = 51, SB_F_ENT_TRUE = 87, SB_F_ENT_PRESENT = 88,
	/* matched against "name" when name_filter says so */
	SB_F_IOKIT_ENTRY_CLASS = 17, SB_F_IOKIT_PROPERTY = 18, SB_F_IOKIT_CONNECTION = 19, SB_F_DEVICE_CONFORMS = 22,
	SB_F_APPLEEVENT = 25, SB_F_RIGHT_NAME = 27, SB_F_FILESYSTEM_NAME = 48, SB_F_MAC_POLICY = 81,
	/* facts of a Mac that no process or file has here: never true */
	SB_F_SYSTEM_ATTRIBUTE = 26, SB_F_PROCESS_ATTRIBUTE = 43, SB_F_EXTENSION_ANCESTOR = 56, SB_F_FILE_ATTRIBUTE = 57,
	SB_F_STORAGE_CLASS = 58,
};

/* who the target of a signal or of a process operation is, as (target ...) names it: a bit per value */
enum { SB_T_SELF = 1, SB_T_PGRP = 2, SB_T_OTHERS = 3, SB_T_CHILDREN = 4, SB_T_SAME_SANDBOX = 5 };

/* network address of a request: family and protocol bits of the profile's network entries */
enum { SB_NET_V4 = 1, SB_NET_V6 = 2, SB_NET_TCP = 4, SB_NET_UDP = 8 };
struct sb_net {
	bool		valid;
	uint8_t		family;		/* SB_NET_V4 or SB_NET_V6 */
	uint8_t		proto;		/* SB_NET_TCP, SB_NET_UDP or 0 */
	bool		loopback;
	uint16_t	port;
};

/* what is asked for; a NULL string or a zero / -1 number means that the operation has no such attribute */
struct sb_request {
	const char	*path;		/* canonical, as it is; the profile's path patterns are lower case */
	const char	*name;		/* the string of name_filter */
	int		name_filter;	/* SB_F_GLOBAL_NAME, SB_F_IPC_NAME, SB_F_SYSCTL_NAME ... */
	const char	*process_path;
	const char	*xattr;		/* the name of the extended attribute */
	const char	*ext_class;	/* the class of the extension being issued */
	const char	*signing_id;
	int		vnode_type;	/* vtype: 1 regular, 2 directory, 5 symlink, 6 socket, 7 fifo */
	int		sock_domain, sock_type, sock_protocol;	/* -1: none */
	unsigned	targets;	/* 1 << SB_T_x */
	struct sb_net	local, remote;
	/* the caller's */
	void		*ctx;
	/* the value of a ${variable} of the profile (lower case for paths is done here), NULL: not set */
	const char	*(*variable)(void *ctx, const char *name);
	/* does the process hold an extension of this class for the path or name? */
	bool		(*extension)(void *ctx, const char *cls, const char *what);
	/* the entitlement of the process: 0 absent, 1 present, 2 the boolean true */
	int		(*entitlement)(void *ctx, const char *key);
};

#define	SB_DENY		0x1		/* the bit of a decision that denies */
#define	SB_NO_REPORT	0x8

struct sb_decision {
	uint32_t	flags;		/* the word of the terminal node: SB_DENY ... */
	int		unknown;	/* 0, or a filter id the evaluator does not know (it did not match) */
};

/* is this a profile that the evaluator can run? */
bool	sb_profile_valid(const uint8_t *code, size_t len);
/* false: the profile is damaged (the caller denies); op below SB_NOPS */
bool	sb_profile_eval(const uint8_t *code, size_t len, int op, const struct sb_request *r, struct sb_decision *d);
/* the number of an operation name, -1: none */
int	sb_op_number(const char *name);
const char *sb_op_name(int op);

#endif
