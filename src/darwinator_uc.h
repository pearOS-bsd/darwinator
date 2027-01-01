/*
 * darwinator_uc.h: IOKit user clients served by another kernel module (a driver).  darwinator keeps the Mach side (the
 * connection ports, MIG); the provider is a node class of the registry and answers open, methods and close.
 * BSD-2-Clause, pearOS.
 */
#ifndef _DARWINATOR_UC_H_
#define _DARWINATOR_UC_H_

#include <sys/types.h>

struct thread;

struct darwinator_uc_args {
	uint32_t	selector;
	const uint64_t	*scalars;
	uint32_t	nscalars;
	const void	*in;			/* the input structure, in kernel memory */
	uint32_t	inlen;
	uint64_t	*scalars_out;
	uint32_t	nscalars_out;		/* in: what the caller has room for; out: what was written */
	void		*out;			/* zeroed, outlen bytes */
	uint32_t	outlen;			/* in: what the caller has room for; out: what was written */
};

struct darwinator_uc_provider {
	const char	*cls;			/* the node's class: "IOAccelerator" */
	const char	*plugin, *plugin_class;	/* IOAccelerator: MetalPluginName, MetalPluginClassName */
	int		(*open)(struct thread *, uint32_t type, void **cookie);		/* an IOReturn */
	/* called without darwinator's lock: it may sleep.  open and close are called under it and may not wait long. */
	int		(*method)(void *cookie, struct thread *, struct darwinator_uc_args *);
	void		(*close)(void *cookie);
};

/* one provider; an errno.  Unregister answers EBUSY while a connection is open. */
int	darwinator_uc_register(const struct darwinator_uc_provider *);
int	darwinator_uc_unregister(const struct darwinator_uc_provider *);

#endif
