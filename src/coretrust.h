/* darwinator: certificate (CMS) code signatures (coretrust.c), CoreTrust's part of the kernel. */
#ifndef _DARWINATOR_CORETRUST_H_
#define _DARWINATOR_CORETRUST_H_

#define	DCT_BROKEN		(-1)	/* the signature does not match the code directory */
#define	DCT_OTHER		1	/* right as far as it can be checked, not anchored in Apple's root */
#define	DCT_APPLE_SOFTWARE	2	/* Apple's own software */
#define	DCT_APP_STORE		3
#define	DCT_DEVELOPER_ID	4
#define	DCT_APPLE_OTHER		5	/* another certificate that Apple issued (development ...) */

/* the hash of a code directory hash type (1 SHA-1, 2 SHA-256, 4 SHA-384); the caller provides it */
void	dct_hash(int type, const void *data, size_t len, uint8_t out[48]);

/*
 * cms/len: the SignedData (contents of the signature's blob wrapper); cd: the code directory that was chosen;
 * primary: the one in slot 0.  *why is set for DCT_BROKEN.  May sleep.
 */
int	dct_evaluate(const void *cms, size_t len, const void *cd, size_t cdlen, const void *primary, size_t plen, const char **why);

#endif
