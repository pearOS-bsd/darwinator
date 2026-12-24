/*
 * ioreg.h: the I/O Kit registry of darwinator: nodes, planes, matching, and OSSerialize's binary form.  No kernel IPC here (mach_ipc.c serves the MIG
 * routines over it); the same files build in userland for the tests and for ioregd (the publisher of the machine's hardware).  BSD-2-Clause, pearOS.
 */
#ifndef _IOREG_H_
#define _IOREG_H_

#ifdef _KERNEL
#include <sys/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif

#define	IOR_NPLANES	4			/* IOService, IOPower, IODeviceTree, IOUSB */
#define	IOR_SERVICE	0
#define	IOR_MAXNODES	2048
#define	IOR_ROOT_ID	0x100000100ULL		/* the id of Root on a Mac; the others follow */

/* keys of the nodes the kernel makes itself; a publisher uses keys from IOR_KEY_PUBLISHER up */
#define	IOR_KEY_ROOT		1
#define	IOR_KEY_PLATFORM	2
#define	IOR_KEY_RESOURCES	3
#define	IOR_KEY_GPU		4		/* the accelerator: the displays hang below it */
#define	IOR_KEY_PUBLISHER	16

/* OSSerialize binary (IOCFSerialize.h): a word per object, the type, the length and the flag of the last object of a collection */
#define	IOS_SIGNATURE	0x000000d3u
#define	IOS_DICT	0x01000000u
#define	IOS_ARRAY	0x02000000u
#define	IOS_SET		0x03000000u
#define	IOS_NUMBER	0x04000000u
#define	IOS_SYMBOL	0x08000000u
#define	IOS_STRING	0x09000000u
#define	IOS_DATA	0x0a000000u
#define	IOS_BOOL	0x0b000000u
#define	IOS_OBJECT	0x0c000000u
#define	IOS_END		0x80000000u

/* a writer of that form into a buffer of fixed size; overflow is remembered, not written */
struct iob { uint8_t *b; size_t n, cap; bool overflow; };

void	iob_init(struct iob *, void *buf, size_t cap);		/* writes the signature */
void	iob_dict(struct iob *, uint32_t pairs, bool last);
void	iob_array(struct iob *, uint32_t count, bool last);
void	iob_key(struct iob *, const char *);
void	iob_str(struct iob *, const char *, bool last);
void	iob_num(struct iob *, uint64_t, int bits, bool last);
void	iob_bool(struct iob *, bool, bool last);
void	iob_data(struct iob *, const void *, size_t, bool last);

/* a parsed object */
struct iov {
	uint32_t	type;			/* IOS_* */
	uint32_t	len;			/* string: without the NUL; data: bytes */
	const uint8_t	*raw;			/* string, symbol, data: the bytes; else NULL */
	uint64_t	num;			/* number, boolean */
	struct iov	*child, *next;		/* collection: members (a dictionary: key, value, key, value ...) */
	const uint8_t	*start, *end;		/* the words of the object in the source */
	const struct iov *ref;			/* IOS_OBJECT: the object that is repeated */
};

struct iotree;
struct iotree	*ior_parse(const void *buf, size_t len);	/* binary; NULL when it is not well formed */
struct iotree	*ior_parse_xml(const char *xml, size_t len);	/* the XML form of a matching dictionary */
const struct iov *ior_tree_root(const struct iotree *);
void		ior_tree_free(struct iotree *);
const struct iov *ior_dict_get(const struct iov *dict, const char *key);
bool		ior_equal(const struct iov *, const struct iov *);

struct ior_node {
	uint64_t	id, key;
	char		name[128], cls[64], location[32];
	uint64_t	parent[IOR_NPLANES];	/* ids; 0: not in the plane */
	uint8_t		*props;			/* signature + dictionary */
	size_t		plen;
	struct iotree	*tree;			/* props, parsed */
	bool		terminated;
};

extern const char *const ior_plane_names[IOR_NPLANES];
int		ior_plane(const char *name);				/* -1: no such plane */
void		ior_reset(void);
struct ior_node	*ior_by_id(uint64_t id);
struct ior_node	*ior_by_key(uint64_t key);
struct ior_node	*ior_next(int *cursor);				/* every live node */
/* adds the node of a key, or changes it (*isnew says which); the parents are keys.  NULL: bad properties, unknown parent or no room */
struct ior_node	*ior_put(uint64_t key, const uint64_t parents[IOR_NPLANES], const char *name, const char *cls, const char *location,
		    const void *props, size_t plen, bool *isnew);
/* takes the node and all below it out of the planes; the ids, leaves first, go into gone[] */
int		ior_terminate(uint64_t key, uint64_t *gone, int max);
int		ior_children(uint64_t id, int plane, uint64_t *out, int max);
bool		ior_in_plane(const struct ior_node *, int plane);
size_t		ior_path(const struct ior_node *, int plane, char *out, size_t outsz);
struct ior_node	*ior_from_path(const char *path);
const char	*ior_superclass(const char *cls);		/* NULL at the top */
bool		ior_conforms(const char *cls, const char *ancestor);
bool		ior_match(const struct ior_node *, const struct iov *matching);

/* a record that a publisher writes to sysctl kern.darwinator.ioreg */
#define	IOR_MAGIC	0x31524f49u		/* "IOR1" */
#define	IOR_OP_PUBLISH	1			/* add, or change */
#define	IOR_OP_TERMINATE 2
#define	IOR_OP_MESSAGE	3			/* an interest message of the node: rdev is the type */
#define	IOR_OP_RESET	4			/* terminate every node of a publisher */

struct ior_record {
	uint32_t	magic, op;
	uint64_t	key, parent[IOR_NPLANES];
	uint64_t	rdev;			/* FreeBSD's device number: the kernel adds "BSD Major" and "BSD Minor" as Darwin programs see them */
	uint32_t	plen, pad;
	char		name[128], cls[64], location[32];
	/* plen bytes of properties follow */
};

#endif
