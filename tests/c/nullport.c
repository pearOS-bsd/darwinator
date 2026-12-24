/* mach_port_deallocate and mach_port_mod_refs of MACH_PORT_NULL, MACH_PORT_DEAD and a name that does not exist. macOS 26.7.2 prints:
 *   name 0 / ffffffff: deallocate 0 mod_refs send 0 sonce 0 recv 15 dead 15;  name 12345: all 15 */
#include <mach/mach.h>
#include <stdio.h>
int main(void) {
	mach_port_name_t n[] = {0, ~0u, 0x12345};
	for (int i = 0; i < 3; i++) printf("name %x: deallocate %d mod_refs send %d sonce %d recv %d dead %d\n", n[i], mach_port_deallocate(mach_task_self(), n[i]),
		mach_port_mod_refs(mach_task_self(), n[i], MACH_PORT_RIGHT_SEND, -1), mach_port_mod_refs(mach_task_self(), n[i], MACH_PORT_RIGHT_SEND_ONCE, -1),
		mach_port_mod_refs(mach_task_self(), n[i], MACH_PORT_RIGHT_RECEIVE, -1), mach_port_mod_refs(mach_task_self(), n[i], MACH_PORT_RIGHT_DEAD_NAME, -1));
	return 0;
}
