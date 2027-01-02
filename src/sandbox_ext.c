/*
 * Sandbox extension tokens as the kernel of macOS 26.7.2 makes and checks them (the calls of libsystem_sandbox: ___sandbox_ms("Sandbox", 5) issue, 6 consume;
 * docs development/SECINITD.md, measured with sandbox_extension_issue_file / _to_process / _consume on the Mac).
 *
 * The token is a string:  HMAC;00;FLAGS;PID;PIDVERSION;CLASSLEN;CLASS;01;DEV;FILEID;01;PATH
 *   HMAC     64 hex digits, HMAC-SHA256 (a per-boot key) of everything after the first ';'
 *   FLAGS    8 hex digits: the flags of the caller masked with 0x30008 (0x30000 = "to process", 8 = canonical)
 *   PID, PIDVERSION  8 hex digits each: the process the token is for (0 for issue_file)
 *   CLASSLEN 16 hex digits: the length of the class name; CLASS: "com.apple.sandbox.container", "com.apple.app-sandbox.read" ...
 *   DEV, FILEID: st_dev (8 hex digits) and the file id (16 hex digits) of the file the token is for
 *   PATH     the canonical path of the file, lower case (the volume of a Mac is case insensitive)
 * A path whose last component does not exist (the Save panel issues for the file that is about to be written): a token all the same, with "00" instead of the "01" before DEV, the device and file id of the
 * parent directory, and the parent's canonical path with the name appended.  A missing directory on the way: ENOENT.  PREFIXMATCH (4): ENOTSUP.  Flags & 1: the string "invalid" (no token, success).
 * Consume checks the HMAC and the field layout (EINVAL if wrong) and answers handle 0; the extension (class and path) is added to the
 * sandbox of the process, where the (extension "class") filter of its profile finds it (sandbox.c).
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/sysent.h>
#include <sys/namei.h>
#include <sys/vnode.h>
#include <sys/stat.h>
#include <sys/fcntl.h>
#include <sys/ucred.h>
#include <crypto/sha2/sha256.h>

#include "darwinator.h"
#include "sandbox.h"

int darwin_sbx_issue(struct thread *td, const uint64_t a[7]);
int darwin_sbx_consume(struct thread *td, const uint64_t a[3]);

#define	SBX_TOKEN_MAX	0x3ff0		/* the buffer of libsystem_sandbox */
#define	SBX_FLAGS_MASK	0x30008
#define	SBX_PROCESS	0x30000
#define	SBX_NOFOLLOW	0x20

static uint8_t sbx_key[32];
static volatile int sbx_key_ready;

static void
sbx_hmac(const char *msg, size_t len, uint8_t out[SHA256_DIGEST_LENGTH])
{
	uint8_t pad[64], inner[SHA256_DIGEST_LENGTH];
	SHA256_CTX c;
	int i;

	if (!sbx_key_ready) {
		arc4rand(sbx_key, sizeof(sbx_key), 0);
		sbx_key_ready = 1;
	}
	for (i = 0; i < 64; i++)
		pad[i] = (i < 32 ? sbx_key[i] : 0) ^ 0x36;
	SHA256_Init(&c); SHA256_Update(&c, pad, 64); SHA256_Update(&c, msg, len); SHA256_Final(inner, &c);
	for (i = 0; i < 64; i++)
		pad[i] = (i < 32 ? sbx_key[i] : 0) ^ 0x5c;
	SHA256_Init(&c); SHA256_Update(&c, pad, 64); SHA256_Update(&c, inner, sizeof(inner)); SHA256_Final(out, &c);
}

static void
sbx_hex(char *dst, const uint8_t *src, size_t n)
{
	static const char hx[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < n; i++) { dst[2 * i] = hx[src[i] >> 4]; dst[2 * i + 1] = hx[src[i] & 15]; }
}

/* a[]: {class, type, path, flags, buffer, pid, pidversion} of ___sandbox_ms("Sandbox", 5, a) (libsystem_sandbox __sandbox_extension_issue) */
int
darwin_sbx_issue(struct thread *td, const uint64_t a[7])
{
	struct nameidata nd;
	struct vattr va;
	char *cls, *kpath, *full = NULL, *freepath = NULL, *tok, *p;
	uint8_t mac[SHA256_DIGEST_LENGTH];
	uint32_t flags = (uint32_t)a[3];
	const char *leaf = "";
	char *slash;
	size_t clen, body;
	int error;

	if (a[4] == 0)
		return (EINVAL);
	if ((flags & 1) != 0)			/* the Mac answers "invalid" and succeeds */
		return (copyout("invalid", (void *)(uintptr_t)a[4], sizeof("invalid")));
	if ((flags & 4) != 0)			/* SANDBOX_EXTENSION_PREFIXMATCH */
		return (EOPNOTSUPP);
	if (a[0] == 0 || a[2] == 0)
		return (EINVAL);
	cls = malloc(128, M_TEMP, M_WAITOK | M_ZERO);
	kpath = malloc(MAXPATHLEN, M_TEMP, M_WAITOK | M_ZERO);
	tok = malloc(SBX_TOKEN_MAX, M_TEMP, M_WAITOK | M_ZERO);
	if ((error = copyinstr((void *)(uintptr_t)a[0], cls, 128, NULL)) != 0 ||
	    (error = copyinstr((void *)(uintptr_t)a[2], kpath, MAXPATHLEN, NULL)) != 0)
		goto out;
	NDINIT(&nd, LOOKUP, ((flags & SBX_NOFOLLOW) ? NOFOLLOW : FOLLOW) | LOCKLEAF | LOCKSHARED, UIO_SYSSPACE, kpath);
	error = namei(&nd);
	if (error == ENOENT && (slash = strrchr(kpath, '/')) != NULL && slash[1] != '\0') {	/* the file is not there yet: its directory */
		leaf = slash + 1;
		*slash = '\0';
		NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF | LOCKSHARED, UIO_SYSSPACE, slash == kpath ? "/" : kpath);
		error = namei(&nd);
		if (error == 0 && nd.ni_vp->v_type != VDIR) {
			NDFREE_PNBUF(&nd);
			vput(nd.ni_vp);
			error = ENOTDIR;
		}
	}
	if (error != 0)
		goto out;
	NDFREE_PNBUF(&nd);
	error = VOP_GETATTR(nd.ni_vp, &va, td->td_ucred);
	if (error == 0)
		error = vn_fullpath_global(nd.ni_vp, &full, &freepath);
	vput(nd.ni_vp);
	if (error != 0)
		goto out;
	{
		char *asked = tok;		/* not used yet: room for the name */

		if (*leaf != '\0')
			snprintf(asked, SBX_TOKEN_MAX, "%s/%s", strcmp(full, "/") == 0 ? "" : full, leaf);
		else
			strlcpy(asked, full, SBX_TOKEN_MAX);
		if ((error = darwin_sbx_may_issue(td, cls, asked, 0)) != 0)
			goto out;
		memset(tok, 0, SBX_TOKEN_MAX);
	}
	for (p = full; *p != '\0'; p++)		/* the volume is case insensitive on a Mac: the path is lower case */
		if (*p >= 'A' && *p <= 'Z')
			*p += 'a' - 'A';
	clen = strlen(cls);
	snprintf(tok + 65, SBX_TOKEN_MAX - 65, "00;%08x;%08x;%08x;%016zx;%s;%s;%08x;%016jx;01;%s", flags & SBX_FLAGS_MASK, (u_int)a[5], (u_int)a[6], clen, cls,
	    *leaf != '\0' ? "00" : "01", (u_int)va.va_fsid, (uintmax_t)va.va_fileid, full);
	if (*leaf != '\0') {	/* the name, lower case like the rest of the path */
		size_t at = strlen(tok + 65);

		if (strcmp(full, "/") != 0)
			strlcat(tok + 65, "/", SBX_TOKEN_MAX - 65);
		strlcat(tok + 65, leaf, SBX_TOKEN_MAX - 65);
		for (p = tok + 65 + at; *p != '\0'; p++)
			if (*p >= 'A' && *p <= 'Z')
				*p += 'a' - 'A';
	}
	body = strlen(tok + 65);
	sbx_hmac(tok + 65, body, mac);
	sbx_hex(tok, mac, sizeof(mac));
	tok[64] = ';';
	error = copyout(tok, (void *)(uintptr_t)a[4], 65 + body + 1);
out:
	if (freepath != NULL)
		free(freepath, M_TEMP);
	free(cls, M_TEMP); free(kpath, M_TEMP); free(tok, M_TEMP);
	return (error);
}

/* "00;FLAGS;PID;PIDVERSION;CLASSLEN;CLASS;..;DEV;FILEID;01;PATH" (ours: the HMAC was right); the body is changed */
static void
sbx_take(struct thread *td, char *body)
{
	char *field[11], *p = body;
	int i;

	for (i = 0; i < 10; i++) {
		field[i] = p;
		if ((p = strchr(p, ';')) == NULL)
			return;
		*p++ = '\0';
	}
	darwin_macpol_extend(td->td_proc->p_pid, field[5], p);
}

/* a[]: {token, length, u64 *handle}: the token is checked (the HMAC), the handle is 0 as on the Mac */
int
darwin_sbx_consume(struct thread *td, const uint64_t a[3])
{
	char *tok;
	uint8_t mac[SHA256_DIGEST_LENGTH];
	char hex[64];
	int error, n;
	uint64_t zero = 0;

	if (a[0] == 0)
		return (EINVAL);
	tok = malloc(SBX_TOKEN_MAX, M_TEMP, M_WAITOK | M_ZERO);
	if ((error = copyinstr((void *)(uintptr_t)a[0], tok, SBX_TOKEN_MAX, NULL)) != 0)
		goto out;
	error = EINVAL;
	for (n = 0; n < 64; n++)
		if (!((tok[n] >= '0' && tok[n] <= '9') || (tok[n] >= 'a' && tok[n] <= 'f')))
			goto out;
	if (tok[64] != ';')
		goto out;
	sbx_hmac(tok + 65, strlen(tok + 65), mac);
	sbx_hex(hex, mac, sizeof(mac));
	if (timingsafe_bcmp(hex, tok, 64) != 0)
		goto out;
	sbx_take(td, tok + 65);
	error = a[2] != 0 ? copyout(&zero, (void *)(uintptr_t)a[2], sizeof(zero)) : 0;
out:
	free(tok, M_TEMP);
	return (error);
}
