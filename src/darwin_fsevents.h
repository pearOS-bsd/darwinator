/*
 * Copyright (c) 2000-2021 Apple Inc. All rights reserved.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_START@
 *
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. The rights granted to you under the License
 * may not be used to create, or enable the creation or redistribution of,
 * unlawful or unlicensed copies of an Apple operating system, or to
 * circumvent, violate, or enable the circumvention or violation of, any
 * terms of an Apple operating system software license agreement.
 *
 * Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this file.
 *
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_END@
 *
 * Modified for pearOS: reduced to the constants of /dev/fsevents that the module uses (event types, argument types, flags,
 * ioctl numbers); the kernel-private declarations of xnu are left out.  Original: bsd/sys/fsevents.h of xnu.
 */
#ifndef _DARWIN_FSEVENTS_H_
#define	_DARWIN_FSEVENTS_H_

#define	FSE_INVALID		-1
#define	FSE_CREATE_FILE		0
#define	FSE_DELETE		1
#define	FSE_STAT_CHANGED	2
#define	FSE_RENAME		3
#define	FSE_CONTENT_MODIFIED	4
#define	FSE_EXCHANGE		5
#define	FSE_FINDER_INFO_CHANGED	6
#define	FSE_CREATE_DIR		7
#define	FSE_CHOWN		8
#define	FSE_XATTR_MODIFIED	9
#define	FSE_XATTR_REMOVED	10
#define	FSE_DOCID_CREATED	11
#define	FSE_DOCID_CHANGED	12
#define	FSE_UNMOUNT_PENDING	13
#define	FSE_CLONE		14
#define	FSE_ACTIVITY		15

#define	FSE_MAX_EVENTS		16
#define	FSE_ACCESS_GRANTED	FSE_INVALID
#define	FSE_ALL_EVENTS		998
#define	FSE_EVENTS_DROPPED	999

#define	FSE_TYPE_MASK		0x0fff
#define	FSE_FLAG_SHIFT		12
#define	FSE_COMBINED_EVENTS		0x0001
#define	FSE_CONTAINS_DROPPED_EVENTS	0x0002

#define	FSE_IGNORE		0
#define	FSE_REPORT		1
#define	FSE_ASK			2

#define	FSE_ARG_VNODE		0x0001
#define	FSE_ARG_STRING		0x0002
#define	FSE_ARG_PATH		0x0003
#define	FSE_ARG_INT32		0x0004
#define	FSE_ARG_INT64		0x0005
#define	FSE_ARG_RAW		0x0006
#define	FSE_ARG_INO		0x0007
#define	FSE_ARG_UID		0x0008
#define	FSE_ARG_DEV		0x0009
#define	FSE_ARG_MODE		0x000a
#define	FSE_ARG_GID		0x000b
#define	FSE_ARG_FINFO		0x000c
#define	FSE_ARG_AUDIT_TOKEN	0x000d
#define	FSE_ARG_DONE		0xb33f

#define	FSE_MODE_HLINK		(1U << 31)
#define	FSE_MODE_LAST_HLINK	(1U << 30)
#define	FSE_REMOTE_DIR_EVENT	(1U << 29)
#define	FSE_TRUNCATED_PATH	(1U << 28)
#define	FSE_MODE_CLONE		(1U << 27)

/* ioctls on /dev/fsevents (the clone) and on the cloned descriptor; the numbers are _IOW('s', 1, 24 bytes) and so on */
#define	DARWIN_FSEVENTS_CLONE			0x80187301UL
#define	DARWIN_FSEVENTS_DEVICE_FILTER		0x800c7364UL	/* {u_int num_devices; u_int64 devices} packed to 4 */
#define	DARWIN_FSEVENTS_WANT_COMPACT_EVENTS	0x20007365UL
#define	DARWIN_FSEVENTS_WANT_EXTENDED_INFO	0x20007366UL
#define	DARWIN_FSEVENTS_GET_CURRENT_ID		0x40087367UL
#define	DARWIN_FSEVENTS_UNMOUNT_PENDING_ACK	0x80047368UL

struct thread;
struct darwin_args;
int	darwin_fsevents_clone(struct thread *, void *uargs);	/* the FSEVENTS_CLONE ioctl on /dev/fsevents (fd): uargs is {event_list, num_events, queue depth, int *fd} */
void	darwin_fsevents_init(void);		/* installs the event wrappers on the Darwin system calls */
int	darwin_fsevents_fini(void);		/* EBUSY while a watcher or a wrapped file exists; else removes the wrappers */

#endif
