/* SPDX-License-Identifier: BSD-2-Clause.  Darwin's access control lists (acl.c). */
#pragma once
int	darwin_acl_set(struct thread *td, const char *upath, int fd, bool follow, const void *xsec);
int	darwin_acl_get(struct thread *td, const char *upath, int fd, bool follow, void *ubuf, size_t *usize);
