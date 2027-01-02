/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The methods of the user clients that the kernel answers (iokit_methods.c).
 */
#ifndef _DARWINATOR_IOKIT_METHODS_H_
#define	_DARWINATOR_IOKIT_METHODS_H_

#include <sys/types.h>

struct thread;

#define	IOM_SCALARS	16
struct iom {			/* io_connect_method, as MIG packs it */
	uint32_t	sel;
	uint32_t	nin, ninbytes;		/* scalars and structure given */
	uint32_t	maxout, maxoutbytes;	/* room for the answer */
	uint64_t	in[IOM_SCALARS];
	const uint8_t	*inbytes;
	uint32_t	nout;			/* the answer */
	uint64_t	out[IOM_SCALARS];
};

/* they return the IOReturn of the call */
int	darwin_rootdomain_method(struct thread *td, struct iom *a);
int	darwin_hidparam_method(struct thread *td, struct iom *a);
/* mach_ipc.c: a program answered a sleep message */
void	darwin_power_ack(uint64_t ref);

#endif
