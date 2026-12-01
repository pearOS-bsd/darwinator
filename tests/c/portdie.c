/* portdie: a request queued on a port that then dies must wake its sender: the send-once reply right is destroyed with the message and the reply port gets MACH_NOTIFY_SEND_ONCE (id 71).
 * Same output on a Mac:  clang portdie.c -o portdie && ./portdie */
#include <mach/mach.h>
#include <mach/mach_port.h>
/* declared here for header trees whose mach_port.h is the kernel one */
extern kern_return_t mach_port_allocate(ipc_space_t, mach_port_right_t, mach_port_name_t *);
extern kern_return_t mach_port_insert_right(ipc_space_t, mach_port_name_t, mach_port_t, mach_msg_type_name_t);
extern kern_return_t mach_port_mod_refs(ipc_space_t, mach_port_name_t, mach_port_right_t, mach_port_delta_t);
#include <stdio.h>
#include <string.h>

int main(void)
{
	mach_port_t service = MACH_PORT_NULL, reply = MACH_PORT_NULL;
	struct { mach_msg_header_t h; char pad[64]; } m;
	kern_return_t kr;

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &service);
	mach_port_insert_right(mach_task_self(), service, service, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply);
	memset(&m, 0, sizeof m);
	m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
	m.h.msgh_size = sizeof(m.h);
	m.h.msgh_remote_port = service;
	m.h.msgh_local_port = reply;
	m.h.msgh_id = 1234;
	kr = mach_msg(&m.h, MACH_SEND_MSG, sizeof(m.h), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
	printf("portdie: send %#x\n", kr);
	mach_port_mod_refs(mach_task_self(), service, MACH_PORT_RIGHT_RECEIVE, -1);	/* the server goes away with the request unread */
	memset(&m, 0, sizeof m);
	kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(m), reply, 3000, MACH_PORT_NULL);
	if (kr == MACH_MSG_SUCCESS)
		printf("portdie: the reply port got message %d (%s)\n", m.h.msgh_id, m.h.msgh_id == 71 ? "send-once destroyed: right" : "unexpected");
	else
		printf("portdie: nothing came (%#x): the sender would wait for ever\n", kr);
	return !(kr == MACH_MSG_SUCCESS && m.h.msgh_id == 71);
}
