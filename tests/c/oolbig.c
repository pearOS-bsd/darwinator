/* oolbig: a message with a large out-of-line region (8 MB, as the pixels of a large window that CoreAnimation sends) arrives whole.  (darwinator once refused regions over 1 MB with
 * MACH_SEND_INVALID_DATA: windows larger than about 500 x 500 points stayed empty.)  Same output on a Mac:  clang oolbig.c -o oolbig && ./oolbig */
#include <mach/mach.h>
#include <mach/mach_port.h>
#include <stdio.h>
#include <string.h>

extern kern_return_t mach_port_allocate(ipc_space_t, mach_port_right_t, mach_port_name_t *);
extern kern_return_t mach_port_insert_right(ipc_space_t, mach_port_name_t, mach_port_t, mach_msg_type_name_t);
extern kern_return_t vm_allocate(vm_map_t, vm_address_t *, vm_size_t, int);

#define SIZE (8u << 20)

int main(void)
{
	mach_port_t port = MACH_PORT_NULL;
	vm_address_t buf = 0;
	struct { mach_msg_header_t h; mach_msg_body_t b; mach_msg_ool_descriptor_t d; mach_msg_trailer_t t; char pad[32]; } m;
	kern_return_t kr;
	unsigned i, bad = 0;

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
	if (vm_allocate(mach_task_self(), &buf, SIZE, VM_FLAGS_ANYWHERE) != 0) return 2;
	for (i = 0; i < SIZE; i += 4096) ((unsigned char *)buf)[i] = (unsigned char)(i >> 12);
	memset(&m, 0, sizeof m);
	m.h.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	m.h.msgh_size = sizeof(m.h) + sizeof(m.b) + sizeof(m.d);
	m.h.msgh_remote_port = port;
	m.h.msgh_id = 77;
	m.b.msgh_descriptor_count = 1;
	m.d.address = (void *)buf;
	m.d.size = SIZE;
	m.d.copy = MACH_MSG_VIRTUAL_COPY;
	m.d.type = MACH_MSG_OOL_DESCRIPTOR;
	kr = mach_msg(&m.h, MACH_SEND_MSG, m.h.msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
	if (kr != 0) { printf("oolbig: send failed %#x\n", kr); return 1; }
	memset(&m, 0, sizeof m);
	kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 3000, MACH_PORT_NULL);
	if (kr != 0 || m.d.size != SIZE) { printf("oolbig: receive %#x, size %u\n", kr, m.d.size); return 1; }
	for (i = 0; i < SIZE; i += 4096) if (((unsigned char *)m.d.address)[i] != (unsigned char)(i >> 12)) bad++;
	printf("oolbig: %u bytes arrived, %u pages wrong\n", m.d.size, bad);
	return bad != 0;
}
