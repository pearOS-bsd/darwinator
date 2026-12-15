PREFIX?=	/usr

all: csrutil mkrootless
csrutil: csrutil.c ../csr.h
	${CC} -O2 -Wall -Wextra -o ${.TARGET} ${.CURDIR}/csrutil.c
mkrootless: mkrootless.c ../csr.h
	${CC} -O2 -Wall -Wextra -o ${.TARGET} ${.CURDIR}/mkrootless.c
clean:
	rm -f csrutil mkrootless
