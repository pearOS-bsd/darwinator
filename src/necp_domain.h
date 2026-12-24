/*
 * The two domain lists of NECP policy sessions, as pure functions (also compiled by the user-space test tests/net/necpdomain.c): the Bloom filter of XNU
 * (bsd/net/bloom_filter.c: three hashes, Jenkins lookup3, MurmurHash3 x86 32 and x64 128, seed 0; lookup3 and MurmurHash3 are public domain) and the
 * search in a domain trie made by user space (bsd/net/trie_utility.c: its memory layout; read for the format only, no code is copied).  The trie comes from
 * a program, so every index is checked.  BSD-2-Clause, pearOS.
 */
#ifndef _DARWIN_NECP_DOMAIN_H_
#define _DARWIN_NECP_DOMAIN_H_

#define	ND_ROL32(x, r)	(((x) << (r)) | ((x) >> (32 - (r))))
#define	ND_ROL64(x, r)	(((x) << (r)) | ((x) >> (64 - (r))))

/* n bytes (at most 8) as a little-endian number */
static inline uint64_t
nd_le(const uint8_t *p, uint32_t n)
{
	uint64_t v = 0;

	while (n > 0)
		v = v << 8 | p[--n];
	return (v);
}

/*
 * XNU's x86-64 and arm64 code for an aligned key (the kernel's copy of a domain is aligned): lookup3, except that the one to three bytes behind the last whole
 * word of the tail are read from the START of the key, not from the current block (net_flowhash_jhash keeps its byte and half word pointers at the key).  A
 * filter made for XNU has these bits.
 */
static inline uint32_t
nd_jenkins(const uint8_t *k, uint32_t len)
{
	const uint8_t *key = k;
	uint32_t a, b, c, t[3] = { 0 }, w, i;

	a = b = c = 0xdeadbeef + len;
	if (len == 0)
		return (c);
	while (len > 12) {
		a += (uint32_t)nd_le(k, 4); b += (uint32_t)nd_le(k + 4, 4); c += (uint32_t)nd_le(k + 8, 4);
		a -= c; a ^= ND_ROL32(c, 4); c += b;
		b -= a; b ^= ND_ROL32(a, 6); a += c;
		c -= b; c ^= ND_ROL32(b, 8); b += a;
		a -= c; a ^= ND_ROL32(c, 16); c += b;
		b -= a; b ^= ND_ROL32(a, 19); a += c;
		c -= b; c ^= ND_ROL32(b, 4); b += a;
		len -= 12;
		k += 12;
	}
	w = len & ~3u;
	for (i = 0; i < w / 4; i++)
		t[i] = (uint32_t)nd_le(k + 4 * i, 4);
	if (len > w)
		t[w / 4] = (uint32_t)nd_le(key + w, len - w);
	a += t[0];
	b += t[1];
	c += t[2];
	c ^= b; c -= ND_ROL32(b, 14);
	a ^= c; a -= ND_ROL32(c, 11);
	b ^= a; b -= ND_ROL32(a, 25);
	c ^= b; c -= ND_ROL32(b, 16);
	a ^= c; a -= ND_ROL32(c, 4);
	b ^= a; b -= ND_ROL32(a, 14);
	c ^= b; c -= ND_ROL32(b, 24);
	return (c);
}

static inline uint32_t
nd_murmur32(const uint8_t *k, uint32_t len)
{
	uint32_t h = 0, x, n;

	for (n = len; n >= 4; n -= 4, k += 4) {
		x = (uint32_t)nd_le(k, 4) * 0xcc9e2d51u;
		h ^= ND_ROL32(x, 15) * 0x1b873593u;
		h = ND_ROL32(h, 13) * 5 + 0xe6546b64u;
	}
	if (n > 0) {
		x = (uint32_t)nd_le(k, n) * 0xcc9e2d51u;
		h ^= ND_ROL32(x, 15) * 0x1b873593u;
	}
	h ^= len;
	h ^= h >> 16; h *= 0x85ebca6bu;
	h ^= h >> 13; h *= 0xc2b2ae35u;
	return (h ^ (h >> 16));
}

static inline uint64_t
nd_fmix64(uint64_t k)
{
	k ^= k >> 33; k *= 0xff51afd7ed558ccdULL;
	k ^= k >> 33; k *= 0xc4ceb9fe1a85ec53ULL;
	return (k ^ (k >> 33));
}

/* the low 32 bits of the first half, as XNU keeps them */
static inline uint32_t
nd_murmur128(const uint8_t *k, uint32_t len)
{
	const uint64_t c1 = 0x87c37b91114253d5ULL, c2 = 0x4cf5ad432745937fULL;
	uint64_t h1 = 0, h2 = 0, x;
	uint32_t n;

	for (n = len; n >= 16; n -= 16, k += 16) {
		x = nd_le(k, 8) * c1; h1 ^= ND_ROL64(x, 31) * c2;
		h1 = (ND_ROL64(h1, 27) + h2) * 5 + 0x52dce729;
		x = nd_le(k + 8, 8) * c2; h2 ^= ND_ROL64(x, 33) * c1;
		h2 = (ND_ROL64(h2, 31) + h1) * 5 + 0x38495ab5;
	}
	if (n > 8) {
		x = nd_le(k + 8, n - 8) * c2; h2 ^= ND_ROL64(x, 33) * c1;
	}
	if (n > 0) {
		x = nd_le(k, n > 8 ? 8 : n) * c1; h1 ^= ND_ROL64(x, 31) * c2;
	}
	h1 ^= len; h2 ^= len;
	h1 += h2; h2 += h1;
	h1 = nd_fmix64(h1); h2 = nd_fmix64(h2);
	return ((uint32_t)(h1 + h2));
}

/* struct net_bloom_filter: u32 number of bits, then the table of u32 */
static inline size_t
nd_bloom_size(uint32_t bits)
{
	return (bits == 0 ? 0 : 4 + 4 * ((size_t)bits / 32 + (bits % 32 != 0)));
}

static inline bool
nd_bloom_bit(const uint32_t *filter, uint32_t hash)
{
	hash %= filter[0];
	return ((filter[1 + hash / 32] >> (hash % 32)) & 1);
}

static inline bool
nd_bloom_contains(const uint32_t *filter, const char *s, uint32_t len)
{
	const uint8_t *k = (const uint8_t *)s;

	return (len > 0 && nd_bloom_bit(filter, nd_jenkins(k, len)) && nd_bloom_bit(filter, nd_murmur32(k, len)) &&
	    nd_bloom_bit(filter, nd_murmur128(k, len)));
}

#define	ND_TRIE_REVERSE		0x1
#define	ND_TRIE_PARTIAL		0x2
#define	ND_TRIE_NULL		0xffff
#define	ND_TRIE_MAP		96		/* printable ASCII, 32 .. 127 */

struct nd_trie_node {
	uint16_t	start, length:15, is_leaf:1, child_map, metadata, metadata_length;
};

/* struct necp_domain_trie_request: 40 bytes, then nodes, child maps and bytes */
struct nd_trie_request {
	uint32_t	id, total_mem_size, nodes_mem_size, maps_mem_size, bytes_mem_size, nodes_count, maps_count, bytes_count, terminator, flags;
};

static inline bool
nd_trie_valid(const struct nd_trie_request *r, size_t len)
{
	return (len >= sizeof(*r) && r->total_mem_size <= len - sizeof(*r) && r->nodes_count <= 0xffff && r->maps_count <= 0xffff &&
	    r->bytes_count <= 0xffff && r->nodes_mem_size == r->nodes_count * sizeof(struct nd_trie_node) &&
	    r->maps_mem_size == (uint64_t)r->maps_count * ND_TRIE_MAP * 2 && r->bytes_mem_size == r->bytes_count &&
	    (uint64_t)r->nodes_mem_size + r->maps_mem_size + r->bytes_mem_size == r->total_mem_size);
}

/* is the string in the trie (r is valid): the whole of it, or with partial matching a leaf right before the terminator character */
static inline bool
nd_trie_search(const struct nd_trie_request *r, const char *string, uint32_t len)
{
	const uint8_t *data = (const uint8_t *)(r + 1), *s = (const uint8_t *)string;
	const struct nd_trie_node *nodes = (const void *)data;
	const uint16_t *maps = (const void *)(data + r->nodes_mem_size);
	const uint8_t *bytes = data + r->nodes_mem_size + r->maps_mem_size;
	bool reverse = (r->flags & ND_TRIE_REVERSE) != 0, partial = false;
	int i = reverse ? (int)len - 1 : 0, step = reverse ? -1 : 1;
	uint32_t current = 0, depth;

	if (len == 0 || len > 0x7fff)
		return (false);
	for (depth = 0; current < r->nodes_count && depth <= r->nodes_count; depth++) {
		const struct nd_trie_node *n = &nodes[current];
		uint32_t x, end = (uint32_t)n->start + n->length;

		if (end > r->bytes_count)
			break;
		for (x = n->start; x < end && i >= 0 && i < (int)len && s[i] == bytes[x]; x++, i += step)
			;
		if (i >= 0 && i < (int)len && (s[i] & 0x80) != 0)
			return (false);
		if (x != end)
			break;
		if (n->is_leaf) {
			if (i < 0 || i >= (int)len)
				return (true);
			if ((r->flags & ND_TRIE_PARTIAL) != 0 && (char)s[i] == (char)r->terminator)
				partial = true;
		}
		if (i < 0 || i >= (int)len || n->child_map >= r->maps_count || s[i] < 32 || s[i] > 127)
			break;
		current = maps[ND_TRIE_MAP * n->child_map + s[i] - 32];
	}
	return (partial);
}

#endif
