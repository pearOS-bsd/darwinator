/*
 * net_xnu_bpf.c: /dev/bpf as XNU has it, on FreeBSD's.  configd's IPConfiguration (bpflib.c) reads and writes raw frames with it: ARP for the router and for address
 * conflicts, DHCP.  The device, its filter programs, write() and most requests are the same; what differs:
 *   - a captured record starts with XNU's struct bpf_hdr (a 32 bit timeval, 18 bytes) and is aligned to 4, FreeBSD's has a 64 bit timeval and is aligned to 8, so read()
 *     is replaced and rewrites the records (they only get shorter);
 *   - struct ifreq is 32 bytes (BIOCSETIF, BIOCGETIF);
 *   - BIOCSETTC (the traffic class of what is written) does not exist: it is accepted and has no effect.
 * BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/capsicum.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/ioccom.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/sysent.h>
#include <sys/syscallsubr.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>

#include "darwinator.h"
#include "net_xnu.h"

static MALLOC_DEFINE(M_NXNU_BPF, "darwin_netxnubpf", "darwinator XNU bpf");

struct nxnu_bpf_hdr {
	int32_t		tv_sec, tv_usec;
	uint32_t	caplen, datalen;
	uint16_t	hdrlen;
} __packed;

#define	NXNU_BPF_WORDALIGN(x)	roundup2((x), 4)
/* XNU pads the header so that what follows the link header is aligned: bh_hdrlen is BPF_WORDALIGN(link + 18) - link (18 on Ethernet) */

static struct fileops nxnu_bpfops;
static const struct fileops *nxnu_bpf_base;

/* the records of one read, in place: returns the new length */
static size_t
nxnu_bpf_convert(char *buf, size_t len)
{
	size_t in = 0, out = 0, end = 0;

	while (in + sizeof(struct bpf_hdr) - 8 <= len) {
		struct bpf_hdr h;
		struct nxnu_bpf_hdr d;
		size_t data, link, hdrlen;

		memcpy(&h, buf + in, MIN(sizeof(h), len - in));
		data = in + h.bh_hdrlen;
		/* the link header of the interface, from FreeBSD's padding of it: Ethernet 14 (26), DLT_NULL 4 (28), raw 0 (32) */
		link = h.bh_hdrlen == 28 ? 4 : h.bh_hdrlen == 32 ? 0 : ETHER_HDR_LEN;
		hdrlen = NXNU_BPF_WORDALIGN(link + sizeof(struct nxnu_bpf_hdr)) - link;
		if (h.bh_hdrlen < hdrlen || data > len || h.bh_caplen > len - data)
			break;
		d.tv_sec = (int32_t)h.bh_tstamp.tv_sec;
		d.tv_usec = (int32_t)h.bh_tstamp.tv_usec;
		d.caplen = h.bh_caplen;
		d.datalen = h.bh_datalen;
		d.hdrlen = hdrlen;
		memmove(buf + out + hdrlen, buf + data, h.bh_caplen);
		memset(buf + out, 0, hdrlen);
		memcpy(buf + out, &d, sizeof(d));
		end = out + hdrlen + d.caplen;
		out += NXNU_BPF_WORDALIGN(hdrlen + d.caplen);
		in += BPF_WORDALIGN(h.bh_hdrlen + h.bh_caplen);
	}
	return (end);
}

static int
nxnu_bpf_read(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	struct iovec iov;
	struct uio kuio;
	size_t size = uio->uio_resid, n;
	char *buf;
	int error;

	if (size == 0 || size > BPF_MAXBUFSIZE)
		return (EINVAL);
	buf = malloc(size, M_NXNU_BPF, M_WAITOK);
	iov.iov_base = buf;
	iov.iov_len = size;
	kuio.uio_iov = &iov;
	kuio.uio_iovcnt = 1;
	kuio.uio_offset = 0;
	kuio.uio_resid = size;		/* bpf wants the size of its buffer, as XNU's does */
	kuio.uio_segflg = UIO_SYSSPACE;
	kuio.uio_rw = UIO_READ;
	kuio.uio_td = td;
	error = nxnu_bpf_base->fo_read(fp, &kuio, cred, flags, td);
	if (error == 0 && (n = nxnu_bpf_convert(buf, size - kuio.uio_resid)) != 0)
		error = uiomove(buf, n, uio);
	free(buf, M_NXNU_BPF);
	return (error);
}

/* the descriptor fd was made by open("/dev/bpf..."): give it the read of XNU's records */
void
nxnu_bpf_attach(struct thread *td, int fd)
{
	struct file *fp;
	cap_rights_t rights;

	if (fget(td, fd, cap_rights_init_one(&rights, CAP_READ), &fp) != 0)
		return;
	if (fp->f_type == DTYPE_VNODE && fp->f_vnode != NULL && fp->f_vnode->v_type == VCHR) {
		if (nxnu_bpf_base == NULL) {	/* (the same values whoever writes them) */
			nxnu_bpfops = *fp->f_ops;
			nxnu_bpfops.fo_read = nxnu_bpf_read;
			nxnu_bpf_base = fp->f_ops;
		}
		if (fp->f_ops == nxnu_bpf_base)
			fp->f_ops = &nxnu_bpfops;
	}
	fdrop(fp, td);
}

/* a request of group 'B'.  *handled: it needed a translation (the answer is the result); the others are FreeBSD's as they are */
int
nxnu_bpf_ioctl(struct thread *td, int fd, u_long com, void *uaddr, bool *handled)
{
	struct file *fp;
	cap_rights_t rights;
	struct ifreq ifr;
	bool ours;
	int error;

	*handled = false;
	if (IOCGROUP(com) != 'B' || fget(td, fd, cap_rights_init_one(&rights, CAP_IOCTL), &fp) != 0)
		return (0);
	ours = fp->f_ops == &nxnu_bpfops;
	fdrop(fp, td);
	if (!ours)
		return (0);
	switch (com & 0xff) {
	case 107:	/* BIOCGETIF */
	case 108:	/* BIOCSETIF */
		if (IOCPARM_LEN(com) != 32)
			return (0);
		*handled = true;
		memset(&ifr, 0, sizeof(ifr));
		if ((com & 0xff) == 108) {
			if ((error = copyin(uaddr, ifr.ifr_name, IFNAMSIZ)) != 0)
				return (error);
			return (kern_ioctl(td, fd, BIOCSETIF, (caddr_t)&ifr));
		}
		if ((error = kern_ioctl(td, fd, BIOCGETIF, (caddr_t)&ifr)) != 0)
			return (error);
		return (copyout(ifr.ifr_name, uaddr, IFNAMSIZ));
	case 123:	/* BIOCSETTC: an int (FreeBSD's 123 is BIOCSETWF, a program) */
		if (IOCPARM_LEN(com) != sizeof(int))
			return (0);
		*handled = true;
		return (0);
	}
	return (0);
}
