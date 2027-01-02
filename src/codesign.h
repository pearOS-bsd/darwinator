/*
 * darwinator: code signatures (codesign.c).  The kernel's part of what XNU (bsd/kern/ubc_subr.c, kern_cs.c) and
 * AppleMobileFileIntegrity do: validate the signature of a Mach-O slice, its page hashes, the cdhash, the entitlements,
 * the trust cache and the cs flags of a process.
 */
#ifndef _DARWINATOR_CODESIGN_H_
#define _DARWINATOR_CODESIGN_H_

struct thread;
struct proc;
struct vnode;
struct darwin_cs;		/* one verified slice (immutable, reference counted) */

#define	DCS_CDHASH_LEN		20

#define	DCS_VALID			0x00000001
#define	DCS_ADHOC			0x00000002
#define	DCS_GET_TASK_ALLOW		0x00000004
#define	DCS_HARD			0x00000100
#define	DCS_KILL			0x00000200
#define	DCS_RESTRICT			0x00000800
#define	DCS_REQUIRE_LV			0x00002000
#define	DCS_ENTITLEMENTS_VALIDATED	0x00004000
#define	DCS_RUNTIME			0x00010000
#define	DCS_LINKER_SIGNED		0x00020000
#define	DCS_DYLD_PLATFORM		0x02000000
#define	DCS_PLATFORM_BINARY		0x04000000
#define	DCS_SIGNED			0x20000000

/* what csops and the other callers need to know of one process */
struct darwin_cs_info {
	struct darwin_cs *cs;		/* NULL: unsigned; else release with darwin_cs_rele */
	uint32_t	flags;
	uint32_t	pidversion;
	bool		platform;
};

void	darwin_cs_init(void);
void	darwin_cs_fini(void);
/* image activator: verify (vnode locked on entry and return, unlocked meanwhile), then attach to the process after exec_new_vmspace */
struct darwin_cs *darwin_cs_load(struct vnode *, struct thread *);
void	darwin_cs_exec(struct thread *, struct proc *, struct darwin_cs *, const char *path);
/* false: no record (not a Mach-O process) */
bool	darwin_cs_lookup(pid_t, struct darwin_cs_info *);
void	darwin_cs_rele(struct darwin_cs *);
void	darwin_cs_setflags(pid_t, uint32_t set, uint32_t clear);
uint32_t darwin_cs_pidversion(pid_t);

const uint8_t *darwin_cs_cdhash(const struct darwin_cs *);
const char *darwin_cs_identifier(const struct darwin_cs *);
const char *darwin_cs_team(const struct darwin_cs *);
const uint8_t *darwin_cs_superblob(const struct darwin_cs *, size_t *);
const uint8_t *darwin_cs_ent(const struct darwin_cs *, bool der, size_t *);	/* with the 8 byte header; NULL: none */
uint64_t darwin_cs_slice_offset(const struct darwin_cs *);

/* the entitlement KEY of the calling process is Boolean true, and its signature allows it */
bool	darwin_cs_entitled(struct proc *, const char *key);
bool	darwin_cs_signed(struct proc *);

/* fcntl F_ADDFILESIGS and friends: 0, or a Darwin-visible errno when enforcement refuses the file */
int	darwin_cs_addfilesigs(struct thread *, struct vnode *, off_t slice);
/* F_CHECK_LV: 0, or EPERM with the reason */
int	darwin_cs_check_lv(struct thread *, struct vnode *, off_t slice, char *why, size_t whylen);
/* whether dyld of the calling process must be told that it is restricted (enforcement only) */
bool	darwin_cs_dyld_restricted(struct proc *);

#endif
