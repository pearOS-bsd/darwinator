/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Memory pressure events (memorystatus.c).
 */
#ifndef _DARWINATOR_MEMORYSTATUS_H_
#define	_DARWINATOR_MEMORYSTATUS_H_

#define	DARWIN_NOTE_VM_PRESSURE	0x80000000u
#define	DARWIN_EVFILT_VM_TAG	0x564d5052U	/* "VMPR" in ext[3]: the knote was EVFILT_VM */

int	darwin_memorystatus_pressure_real(void);	/* syscalls_admin.c */
int	darwin_memorystatus_pressure(void);
int	darwin_memorypressure_trigger(int value);
void	darwin_memorystatus_init(void);
struct thread;
struct darwin_args;
int	darwin_memorystatus_control(struct thread *td, struct darwin_args *uap);
void	darwin_memorystatus_fini(void);

#endif
