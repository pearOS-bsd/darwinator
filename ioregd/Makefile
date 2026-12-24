# ioregd: the publisher of the hardware into the I/O Kit registry (FreeBSD)
.PATH: ${.CURDIR}/../src
PROG=	ioregd
SRCS=	ioregd.c ioreg.c
MAN=
CFLAGS+=	-I${.CURDIR}/../src
LDADD=	-lgeom -lusb -lbsdxml -lsbuf
BINDIR?=	/usr/libexec/pearos

.include <bsd.prog.mk>
