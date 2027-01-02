/*
 * The evaluator of compiled sandbox profiles.  Layout and semantics were read from Sandbox.kext 300.0 of macOS 26.7.2 (_eval,
 * _sb_fsa_evaluate) and from profiles that the Mac's libsandbox compiled (docs development/SEATBELT.md):
 *
 *   u16 type (0: one profile), u16 nodes, u8 operations, u8 variables, 6 bytes of 0, u16 regular expressions, u16 0
 *   u16 regex[expressions]      pool offsets of the compiled regular expressions (filter | 0x80 takes an index into it)
 *   u16 variable[variables]     pool offsets (in 8 byte units) of the names of ${...} variables
 *   u16 operation[operations]   the node where the evaluation of an operation starts
 *   (padding to 8) node[nodes]  {u8 0, u8 filter, u16 argument, u16 next if it matches, u16 next if not} or {u8 1, u24 decision}
 *   pool                        entries on 8 byte boundaries: {u16 length, bytes} for patterns and strings, 4 bytes for addresses
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifdef _KERNEL
#include <sys/param.h>
#include <sys/systm.h>
#else
#include <string.h>
#include <strings.h>
#endif

#include "sb_eval.h"

static const char *const sb_ops[SB_NOPS] = {
#include "sb_ops.h"
};

struct sb_prof {
	const uint8_t	*nodes, *pool, *ops, *vars, *res;
	size_t		poollen;
	unsigned	nnodes, nvars, nres;
};

static unsigned
u16(const uint8_t *p)
{
	return (p[0] | p[1] << 8);
}

static bool
sb_parse(const uint8_t *code, size_t len, struct sb_prof *p)
{
	size_t at;

	if (code == NULL || len < 16 || u16(code) != 0 || code[4] != SB_NOPS)
		return (false);
	p->nnodes = u16(code + 2);
	p->nvars = code[5];
	p->nres = u16(code + 12);
	p->res = code + 16;
	p->vars = p->res + 2 * (size_t)p->nres;
	p->ops = p->vars + 2 * p->nvars;
	at = (16 + 2 * (size_t)p->nres + 2 * p->nvars + 2 * SB_NOPS + 7) & ~(size_t)7;
	if (p->nnodes == 0 || at + 8 * (size_t)p->nnodes > len)
		return (false);
	p->nodes = code + at;
	p->pool = p->nodes + 8 * (size_t)p->nnodes;
	p->poollen = len - (at + 8 * (size_t)p->nnodes);
	return (true);
}

bool
sb_profile_valid(const uint8_t *code, size_t len)
{
	struct sb_prof p;
	const uint8_t *n;
	unsigned i;

	if (!sb_parse(code, len, &p))
		return (false);
	for (i = 0; i < SB_NOPS; i++)
		if (u16(p.ops + 2 * i) >= p.nnodes)
			return (false);
	for (i = 0; i < p.nnodes; i++) {
		n = p.nodes + 8 * i;
		if (n[0] > 1 || (n[0] == 0 && (u16(n + 4) >= p.nnodes || u16(n + 6) >= p.nnodes)))
			return (false);
	}
	return (true);
}

/* the {length, bytes} entry at a pool offset */
static const uint8_t *
sb_entry(const struct sb_prof *p, unsigned offset, unsigned *len)
{
	size_t at = (size_t)offset * 8;

	if (at + 2 > p->poollen || at + 2 + u16(p->pool + at) > p->poollen)
		return (NULL);
	*len = u16(p->pool + at);
	return (p->pool + at + 2);
}

/* a NUL terminated copy of a string entry (its length counts the NUL) */
static const char *
sb_string(const struct sb_prof *p, unsigned offset)
{
	unsigned len;
	const uint8_t *s = sb_entry(p, offset, &len);

	return (s != NULL && len > 0 && s[len - 1] == 0 ? (const char *)s : NULL);
}

static char
sb_lower(char c)
{
	return (c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c);
}

/* how many bytes at s the variable matches (0: none) */
static size_t
sb_variable(const struct sb_prof *p, const struct sb_request *r, unsigned idx, const char *s, size_t len, bool fold)
{
	const char *name, *v;
	size_t n, i;

	if (idx >= p->nvars || (name = sb_string(p, u16(p->vars + 2 * idx))) == NULL)
		return (0);
	if (strcasecmp(name, "ANY_UUID") == 0) {	/* any UUID, 8-4-4-4-12 hex digits; in a path pattern the name is in lower case */
		for (i = 0; i < 36 && i < len; i++)
			if (i == 8 || i == 13 || i == 18 || i == 23 ? s[i] != '-' :
			    !((s[i] >= '0' && s[i] <= '9') || (sb_lower(s[i]) >= 'a' && sb_lower(s[i]) <= 'f')))
				break;
		return (i == 36 ? 36 : 0);
	}
	if (r->variable == NULL || (v = r->variable(r->ctx, name)) == NULL || (n = strlen(v)) == 0 || n > len)
		return (0);
	for (i = 0; i < n; i++)
		if (s[i] != (fold ? sb_lower(v[i]) : v[i]))
			return (0);
	return (n);
}

#define	SB_DEPTH	32

/*
 * The pattern machine (_sb_fsa_evaluate).  A test sets "matched"; 0x80|n jumps over n+2 bytes when it is not set, 0x0f goes back to the
 * last branch point when it is not set.  Positions are kept on a stack for the repetitions of a regular expression.
 */
static bool
sb_pattern(const struct sb_prof *p, const struct sb_request *r, unsigned offset, const char *s, size_t len, bool fold)
{
	unsigned codelen, pc = 0, next, depth = 0, back_pc = 0, back_depth = 0, steps;
	const uint8_t *code = sb_entry(p, offset, &codelen);
	uint16_t stack[SB_DEPTH];
	size_t pos = 0, n, i, count;
	bool matched = false, back = false;
	uint8_t b;

	if (code == NULL || len >= 0x10000)
		return (false);
	/* the bound stops a damaged profile; a good one moves forward or uses up the string */
	for (steps = 0; steps < 0x100000 && pc < codelen; steps++) {
		b = code[pc];
		if (b & 0x80) {
			next = pc + (matched ? 1 : (b & 0x7f) + 2);
		} else if (b >= 0x40) {			/* a literal of (b & 0x3f) + 1 bytes */
			n = (b & 0x3f) + 1;
			if (pc + 1 + n > codelen)
				return (false);
			matched = n <= len - pos && memcmp(code + pc + 1, s + pos, n) == 0;
			if (matched)
				pos += n;
			next = pc + 1 + n;
		} else if (b & 0x10) {			/* a variable */
			n = sb_variable(p, r, b & 0xf, s + pos, len - pos, fold);
			matched = n != 0;
			pos += n;
			next = pc + 1;
		} else {
			switch (b) {
			case 0x00:			/* the end of the string */
				matched = pos == len;
				next = pc + 1;
				break;
			case 0x01:			/* a variable with a 16 bit number */
				if (pc + 3 > codelen)
					return (false);
				n = sb_variable(p, r, u16(code + pc + 1), s + pos, len - pos, fold);
				matched = n != 0;
				pos += n;
				next = pc + 3;
				break;
			case 0x02:			/* past the next such byte */
			case 0x03:			/* the same, and come back here for the one after it */
				if (pc + 1 >= codelen)
					return (false);
				matched = false;
				while (pos < len && !matched)
					matched = (uint8_t)s[pos++] == code[pc + 1];
				if (b == 0x03 && matched) {
					if (back || depth >= SB_DEPTH)
						return (false);
					stack[depth++] = pos;
					back = true;
					back_pc = pc;
					back_depth = depth;
				}
				next = pc + 2;
				break;
			case 0x04:			/* a long literal */
				if (pc + 1 >= codelen)
					return (false);
				n = code[pc + 1] + 0x41;
				if (pc + 2 + n > codelen)
					return (false);
				matched = n <= len - pos && memcmp(code + pc + 2, s + pos, n) == 0;
				if (matched)
					pos += n;
				next = pc + 2 + n;
				break;
			case 0x05:			/* back to the saved position */
				if (depth == 0)
					return (false);
				pos = stack[depth - 1];
				next = pc + 1;
				break;
			case 0x06:			/* save the position */
				if (depth >= SB_DEPTH)
					return (false);
				stack[depth++] = pos;
				next = pc + 1;
				break;
			case 0x07:
				if (depth == 0)
					return (false);
				depth--;
				next = pc + 1;
				break;
			case 0x08:			/* the long form of 0x80|n */
				if (pc + 3 > codelen)
					return (false);
				next = pc + (matched ? 3 : u16(code + pc + 1) + 0x84);
				break;
			case 0x0a:
				return (true);
			case 0x0b:			/* a set of ranges: once, or with 0x80 as long as it matches */
				if (pc + 2 > codelen)
					return (false);
				count = (code[pc + 1] & 0x7f) + 1;
				if (pc + 2 + 2 * count > codelen)
					return (false);
				matched = false;
				while (pos < len) {
					for (i = 0; i < count; i++)
						if ((uint8_t)s[pos] >= code[pc + 2 + 2 * i] && (uint8_t)s[pos] <= code[pc + 3 + 2 * i])
							break;
					if (i == count)
						break;
					pos++;
					if (!(code[pc + 1] & 0x80)) {
						matched = true;
						break;
					}
				}
				next = pc + 2 + 2 * count;
				break;
			case 0x0f:
				if (matched) {
					next = pc + 1;
					break;
				}
				if (!back || back_depth > depth || back_depth == 0)
					return (false);
				back = false;
				depth = back_depth - 1;
				pos = stack[depth];
				pc = back_pc;		/* the only way back */
				continue;
			default:
				return (false);
			}
		}
		if (next <= pc)
			return (false);
		pc = next;
	}
	return (false);
}

#define	SB_RE_MAX	768

/* add the instruction at pc, and what it reaches without a character, to a list; mark: the position it was added for */
static void
sb_re_add(const uint8_t *code, unsigned codelen, uint16_t *list, unsigned *n, uint16_t *mark, unsigned pc, size_t pos,
    size_t len, bool *match)
{
	uint16_t stack[64];
	unsigned sp = 0;

	stack[sp++] = pc;
	while (sp > 0) {
		pc = stack[--sp];
		if (pc >= codelen || mark[pc] == (uint16_t)(pos + 1))
			continue;
		mark[pc] = pos + 1;
		switch (code[pc]) {
		case 0x0a:			/* jump */
			if (pc + 2 < codelen)
				stack[sp++] = u16(code + pc + 1);
			break;
		case 0x2f:			/* both ways */
			if (pc + 2 < codelen && sp + 2 <= 64) {
				stack[sp++] = u16(code + pc + 1);
				stack[sp++] = pc + 3;
			}
			break;
		case 0x19:			/* ^ */
			if (pos == 0 && sp < 64)
				stack[sp++] = pc + 1;
			break;
		case 0x29:			/* $ */
			if (pos == len && sp < 64)
				stack[sp++] = pc + 1;
			break;
		case 0x15:
			*match = true;
			break;
		default:
			list[(*n)++] = pc;
			break;
		}
	}
}

/*
 * A regular expression of libsandbox (AppleMatch form, version 3): {u32 version big endian, u16 length, code}.  The code is run as a
 * set of states, so the time is bounded by length of the string times length of the code.
 */
static bool
sb_regex(const struct sb_prof *p, unsigned index, const char *s, size_t len)
{
	const uint8_t *e, *code;
	uint16_t mark[SB_RE_MAX], a[SB_RE_MAX], b[SB_RE_MAX], *cur = a, *next = b, *t;
	unsigned elen, codelen, ncur = 0, nnext, i, k, pc, count, after;
	size_t pos;
	uint8_t c, lo, hi;
	bool match = false, hit;

	if (index >= p->nres || (e = sb_entry(p, u16(p->res + 2 * index), &elen)) == NULL || elen < 6 ||
	    e[0] != 0 || e[1] != 0 || e[2] != 0 || e[3] != 3)
		return (false);
	codelen = u16(e + 4);
	if (codelen > elen - 6 || codelen > SB_RE_MAX || len >= 0xfffe)
		return (false);
	code = e + 6;
	memset(mark, 0, sizeof(mark));
	sb_re_add(code, codelen, cur, &ncur, mark, 0, 0, len, &match);
	for (pos = 0; pos < len && ncur > 0 && !match; pos++) {
		c = s[pos];
		nnext = 0;
		for (i = 0; i < ncur; i++) {
			pc = cur[i];
			hit = false;
			after = pc + 1;
			if (code[pc] == 0x02) {
				after = pc + 2;
				hit = after <= codelen && code[pc + 1] == c;
			} else if (code[pc] == 0x09)
				hit = true;
			else if ((code[pc] & 0xf) == 0xb) {	/* (count << 4 | 0xb) ranges; lo > hi wraps round */
				count = code[pc] >> 4;
				after = pc + 1 + 2 * count;
				for (k = 0; after <= codelen && k < count && !hit; k++) {
					lo = code[pc + 1 + 2 * k];
					hi = code[pc + 2 + 2 * k];
					hit = lo <= hi ? c >= lo && c <= hi : c >= lo || c <= hi;
				}
			}
			if (hit)
				sb_re_add(code, codelen, next, &nnext, mark, after, pos + 1, len, &match);
		}
		t = cur;
		cur = next;
		next = t;
		ncur = nnext;
	}
	return (match);
}

static bool
sb_match(const struct sb_prof *p, const struct sb_request *r, bool re, unsigned arg, const char *s, bool fold)
{
	char low[SB_PATH_MAX];
	size_t i;

	for (i = 0; s[i] != 0 && i < sizeof(low) - 1; i++)
		low[i] = fold ? sb_lower(s[i]) : s[i];
	if (s[i] != 0)
		return (false);
	low[i] = 0;
	return (re ? sb_regex(p, arg, low, i) : sb_pattern(p, r, arg, low, i, fold));
}

/* {u8 family and protocol bits, u8 localhost, u16 port (0: any)} */
static bool
sb_net_match(const struct sb_prof *p, unsigned arg, const struct sb_net *a)
{
	const uint8_t *e;

	if (!a->valid || (size_t)arg * 8 + 4 > p->poollen)
		return (false);
	e = p->pool + (size_t)arg * 8;
	if ((e[0] & a->family) == 0)
		return (false);
	if ((e[0] & (SB_NET_TCP | SB_NET_UDP)) != 0 && (e[0] & a->proto) == 0)
		return (false);
	if (e[1] != 0 && !a->loopback)
		return (false);
	return (u16(e + 2) == 0 || u16(e + 2) == a->port);
}

static bool
sb_filter(const struct sb_prof *p, const struct sb_request *r, unsigned filter, unsigned arg, struct sb_decision *d)
{
	const char *s;
	bool re = (filter & 0x80) != 0;

	filter &= 0x7f;
	switch (filter) {
	case SB_F_PATH:
	case SB_F_MOUNT_PATH:
		return (r->path != NULL && sb_match(p, r, re, arg, r->path, true));
	case SB_F_PROCESS_PATH:
		return (r->process_path != NULL && sb_match(p, r, re, arg, r->process_path, true));
	case SB_F_IPC_NAME:
	case SB_F_GLOBAL_NAME:
	case SB_F_LOCAL_NAME:
	case SB_F_CONTROL_NAME:
	case SB_F_SYSCTL_NAME:
	case SB_F_XPC_SERVICE_NAME:
	case SB_F_IOKIT_ENTRY_CLASS:
	case SB_F_IOKIT_PROPERTY:
	case SB_F_IOKIT_CONNECTION:
	case SB_F_DEVICE_CONFORMS:
	case SB_F_APPLEEVENT:
	case SB_F_RIGHT_NAME:
	case SB_F_FILESYSTEM_NAME:
	case SB_F_MAC_POLICY:
		return (r->name != NULL && r->name_filter == (int)filter && sb_match(p, r, re, arg, r->name, false));
	case SB_F_PREFERENCE_DOMAIN:		/* libsandbox writes the pattern in lower case, the kernel folds the name */
		return (r->name != NULL && r->name_filter == (int)filter && sb_match(p, r, re, arg, r->name, true));
	case SB_F_XATTR:
		return (r->xattr != NULL && sb_match(p, r, re, arg, r->xattr, false));
	case SB_F_EXTENSION_CLASS:
		return (r->ext_class != NULL && sb_match(p, r, re, arg, r->ext_class, false));
	case SB_F_SYSTEM_ATTRIBUTE:
	case SB_F_PROCESS_ATTRIBUTE:
	case SB_F_EXTENSION_ANCESTOR:
	case SB_F_FILE_ATTRIBUTE:
	case SB_F_STORAGE_CLASS:
		return (false);
	case SB_F_SIGNING_ID:
		return (r->signing_id != NULL && sb_match(p, r, re, arg, r->signing_id, false));
	case SB_F_LOCAL:
		return (sb_net_match(p, arg, &r->local));
	case SB_F_REMOTE:
		return (sb_net_match(p, arg, &r->remote));
	case SB_F_SOCK_DOMAIN:
		return (r->sock_domain == (int)arg);
	case SB_F_SOCK_TYPE:
		return (r->sock_type == (int)arg);
	case SB_F_SOCK_PROTOCOL:
		return (r->sock_protocol == (int)arg);
	case SB_F_TARGET:
		return (arg < 32 && (r->targets & (1u << arg)) != 0);
	case SB_F_VNODE_TYPE:
		return (r->vnode_type == (int)arg);
	case SB_F_EXTENSION:
		s = sb_string(p, arg);
		return (s != NULL && r->extension != NULL && (r->path != NULL || r->name != NULL) &&
		    r->extension(r->ctx, s, r->path != NULL ? r->path : r->name));
	case SB_F_ENT_TRUE:
	case SB_F_ENT_PRESENT:
	case SB_F_ENT_LOAD:
		s = sb_string(p, arg);
		return (s != NULL && r->entitlement != NULL && r->entitlement(r->ctx, s) >= (filter == SB_F_ENT_TRUE ? 2 : 1));
	default:
		d->unknown = filter;
		return (false);
	}
}

bool
sb_profile_eval(const uint8_t *code, size_t len, int op, const struct sb_request *r, struct sb_decision *d)
{
	struct sb_prof p;
	const uint8_t *n;
	unsigned node, steps;

	d->flags = SB_DENY;
	d->unknown = 0;
	if (op < 0 || op >= SB_NOPS || !sb_parse(code, len, &p))
		return (false);
	node = u16(p.ops + 2 * op);
	for (steps = 0; steps <= p.nnodes; steps++) {
		if (node >= p.nnodes)
			return (false);
		n = p.nodes + 8 * node;
		if (n[0] == 1) {
			d->flags = n[1] | n[2] << 8 | n[3] << 16;
			return (true);
		}
		if (n[0] != 0)
			return (false);
		node = sb_filter(&p, r, n[1], u16(n + 2), d) ? u16(n + 4) : u16(n + 6);
	}
	return (false);
}

int
sb_op_number(const char *name)
{
	int i;

	for (i = 0; i < SB_NOPS; i++)
		if (strcmp(sb_ops[i], name) == 0)
			return (i);
	return (-1);
}

const char *
sb_op_name(int op)
{
	return (op >= 0 && op < SB_NOPS ? sb_ops[op] : "?");
}
