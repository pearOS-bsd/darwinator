/*
 * The harness of src/coretrust.c: ct FILE [ANCHOR.der] evaluates the certificate signature of a Mach-O program
 * (x86_64 slice of a universal file) and prints the class.  ANCHOR replaces Apple's root (for a chain of our own).
 * ct -r CMS CONTENT [ANCHOR.der]: a detached SignedData over CONTENT (as a code directory) instead of a program.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>

#include "../../src/coretrust.h"

extern uint8_t dct_anchor[32];

void
dct_hash(int type, const void *data, size_t len, uint8_t out[48])
{
	memset(out, 0, 48);
	if (type == 1)
		SHA1(data, len, out);
	else if (type == 4)
		SHA384(data, len, out);
	else
		SHA256(data, len, out);
}

static uint32_t be(const uint8_t *p) { return ((uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]); }
static uint32_t le(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return (v); }

static uint8_t *
slurp(const char *path, size_t *n)
{
	FILE *f = fopen(path, "rb");
	uint8_t *d;

	if (f == NULL || fseek(f, 0, SEEK_END) != 0) {
		perror(path);
		exit(2);
	}
	*n = ftell(f);
	rewind(f);
	d = malloc(*n);
	if (fread(d, 1, *n, f) != *n)
		exit(2);
	fclose(f);
	return (d);
}

int
main(int argc, char **argv)
{
	const uint8_t *cd = NULL, *primary = NULL, *cms = NULL, *sb = NULL;
	size_t n, cdlen = 0, plen = 0, cmslen = 0, base = 0, o;
	const char *why = NULL;
	uint8_t *d, h[48];
	uint32_t i;
	int r, best = 0;

	if (argc > 3 && strcmp(argv[1], "-r") == 0) {
		cms = slurp(argv[2], &cmslen);
		cd = slurp(argv[3], &cdlen);
		primary = cd, plen = cdlen;
		if (argc > 4) {
			size_t an;
			uint8_t *a = slurp(argv[4], &an);

			dct_hash(2, a, an, h);
			memcpy(dct_anchor, h, 32);
		}
		goto eval;
	}
	if (argc < 2)
		return (2);
	d = slurp(argv[1], &n);
	if (argc > 2) {
		size_t an;
		uint8_t *a = slurp(argv[2], &an);

		dct_hash(2, a, an, h);
		memcpy(dct_anchor, h, 32);
	}
	if (be(d) == 0xcafebabe)
		for (i = 0; i < be(d + 4); i++)
			if (be(d + 8 + i * 20) == 0x01000007)
				base = be(d + 16 + i * 20);
	for (o = base + 32, i = 0; i < le(d + base + 16); i++, o += le(d + o + 4))
		if (le(d + o) == 0x1d)
			sb = d + base + le(d + o + 8);
	if (sb == NULL) {
		printf("unsigned\n");
		return (1);
	}
	for (i = 0; i < be(sb + 8); i++) {
		uint32_t type = be(sb + 12 + i * 8);
		const uint8_t *b = sb + be(sb + 16 + i * 8);

		if (type == 0 || (type >= 0x1000 && type < 0x1005)) {
			int rank = b[37] == 4 ? 4 : b[37] == 2 ? 3 : 1;

			if (type == 0)
				primary = b, plen = be(b + 4);
			if (rank > best)
				best = rank, cd = b, cdlen = be(b + 4);
		} else if (type == 0x10000 && be(b + 4) > 8)
			cms = b + 8, cmslen = be(b + 4) - 8;
	}
	if (cms == NULL) {
		printf("ad hoc\n");
		return (0);
	}
eval:
	r = dct_evaluate(cms, cmslen, cd, cdlen, primary, plen, &why);
	printf("%s\n", r == DCT_BROKEN ? why : r == DCT_OTHER ? "other" : r == DCT_APPLE_SOFTWARE ? "apple software" :
	    r == DCT_APP_STORE ? "app store" : r == DCT_DEVELOPER_ID ? "developer id" : "apple issued");
	return (r == DCT_BROKEN ? 1 : 0);
}
