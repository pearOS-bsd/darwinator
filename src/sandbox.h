/*
 * The sandbox of a process and its enforcement (sandbox.c).
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef DARWINATOR_SANDBOX_H
#define DARWINATOR_SANDBOX_H

struct darwin_sbx;		/* one process: its profile and the extensions it has consumed */

/* NULL: the evaluator cannot run this byte code (the process is not restricted) */
struct darwin_sbx *darwin_sbx_new(struct thread *, const void *code, size_t len);
struct darwin_sbx *darwin_sbx_dup(struct darwin_sbx *);	/* for the child of a fork */
void	darwin_sbx_hold(struct darwin_sbx *);
void	darwin_sbx_rele(struct darwin_sbx *);
void	darwin_sbx_add_extension(struct darwin_sbx *, const char *cls, const char *path);

/* sandbox_check(): args are those of the Sandbox call 2; true: *deny is the answer */
int	darwin_sbx_may_issue(struct thread *td, const char *cls, const char *path, int vtype);
bool	darwin_sbx_check_call(struct thread *, pid_t, const uint64_t a[7], bool *deny);
/* wraps the system calls that a profile restricts; after every other table change */
void	darwin_sbx_gate_init(void);

#endif
