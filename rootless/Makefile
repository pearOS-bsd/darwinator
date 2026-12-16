# mac_rootless: System Integrity Protection as a mac(9) policy.  make SYSDIR=/usr/src/sys
KMOD=	mac_rootless
SRCS=	mac_rootless.c vnode_if.h
CFLAGS+=	-I${.CURDIR}

.include <bsd.kmod.mk>
