/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The thread state flavors of thread_get_state / thread_set_state (mach_state.c).
 */
#ifndef _DARWINATOR_MACH_STATE_H_
#define	_DARWINATOR_MACH_STATE_H_

#include <sys/types.h>

struct thread;

/* a work buffer for the two calls below (they run with locks held and cannot allocate) */
void	*darwin_state_buf_alloc(void);
void	 darwin_state_buf_free(void *buf);
/* td is the calling thread or is held; they return a kern_return_t */
int	 darwin_state_get(struct thread *td, uint32_t flavor, uint32_t *state, uint32_t *count, void *buf);
int	 darwin_state_set(struct thread *td, uint32_t flavor, const uint32_t *state, uint32_t count, void *buf);
/* a thread that is being made: it inherits no debug registers */
void	 darwin_state_newthread(struct thread *newtd);

/* darwin_amd64.c: a FreeBSD trap number as the x86 vector that a Mac gives */
uint16_t darwin_trapno(int trapno);

#endif
