/* the registry core (src/ioreg.c) in userland: cc -Isrc tests/ioreg_test.c src/ioreg.c */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "ioreg.h"

static struct ior_node *
put(uint64_t key, uint64_t parent, const char *name, const char *cls, const char *k, const char *v)
{
	uint64_t par[IOR_NPLANES] = { parent, 0, 0, 0 };
	uint8_t b[256];
	struct iob o;
	bool isnew;

	iob_init(&o, b, sizeof(b));
	iob_dict(&o, k != NULL, true);
	if (k != NULL) { iob_key(&o, k); iob_str(&o, v, true); }
	return (ior_put(key, par, name, cls, NULL, o.b, o.n, &isnew));
}

static bool
matches(const struct ior_node *n, const char *xml)
{
	struct iotree *t = ior_parse_xml(xml, strlen(xml));
	bool r;

	assert(t != NULL);
	r = ior_match(n, ior_tree_root(t));
	ior_tree_free(t);
	return (r);
}

int
main(void)
{
	struct ior_node *m, *u;
	uint64_t ids[16], gone[16];
	char path[256];
	uint8_t b[256];
	struct iob o;
	struct iotree *t;

	assert(put(1, 0, "Root", "IORegistryEntry", NULL, NULL) != NULL);
	assert(put(2, 1, "Mac", "IOPlatformExpertDevice", "IOPlatformUUID", "X") != NULL);
	assert((m = put(100, 2, "Media", "IOMedia", "BSD Name", "disk0")) != NULL);
	assert((u = put(101, 2, "Kbd", "IOUSBHostDevice", "idVendor", "v")) != NULL);
	assert(put(102, 999, "orphan", "IOService", NULL, NULL) == NULL);
	assert(matches(m, "<dict><key>IOProviderClass</key><string>IOMedia</string></dict>"));
	assert(matches(m, "<dict><key>IOProviderClass</key><string>IOService</string><key>BSD Name</key><string>disk0</string></dict>"));
	assert(!matches(m, "<dict><key>BSD Name</key><string>disk1</string></dict>"));
	assert(!matches(m, "<dict></dict>"));
	assert(matches(m, "<dict><key>IOPropertyMatch</key><dict><key>BSD Name</key><string>disk0</string></dict></dict>"));
	assert(matches(u, "<dict><key>IOProviderClass</key><string>IOUSBDevice</string></dict>"));
	assert(matches(u, "<dict><key>IONameMatch</key><array><string>x</string><string>Kbd</string></array></dict>"));
	assert(matches(u, "<dict><key>IOParentMatch</key><dict><key>IOProviderClass</key><string>IOPlatformExpertDevice</string></dict></dict>"));
	assert(ior_path(m, 0, path, sizeof(path)) > 0 && strcmp(path, "IOService:/Media") == 0);
	assert(ior_from_path(path) == m && ior_from_path("IOService:/") == ior_by_key(2) && ior_from_path("IOService:/nothing") == NULL);
	assert(ior_children(ior_by_key(2)->id, 0, ids, 16) == 2 && ids[0] == m->id);
	/* binary: a dictionary with a repeated string, as IOCFSerialize writes it */
	iob_init(&o, b, sizeof(b));
	iob_dict(&o, 2, true);
	iob_key(&o, "IOProviderClass"); iob_str(&o, "IOMedia", false);
	iob_key(&o, "IOClass"); { uint32_t w = IOS_OBJECT | IOS_END | 2; memcpy(o.b + o.n, &w, 4); o.n += 4; }
	assert((t = ior_parse(o.b, o.n)) != NULL && ior_match(m, ior_tree_root(t)));
	ior_tree_free(t);
	for (size_t i = 0; i < o.n; i++)		/* cut off anywhere: refused or parsed, never read past the end */
		ior_tree_free(ior_parse(o.b, i));
	srand(1);
	for (int i = 0; i < 200000; i++) {
		uint8_t f[128];
		size_t n = 4 + rand() % 120;

		for (size_t k = 0; k < n; k++) f[k] = rand() & (k % 4 == 3 ? 0x8f : k % 4 == 0 ? 0x1f : 0);
		uint32_t sig = IOS_SIGNATURE; memcpy(f, &sig, 4);
		ior_tree_free(ior_parse(f, n));
	}
	/* a dictionary that names itself again is refused */
	iob_init(&o, b, sizeof(b));
	iob_dict(&o, 1, true);
	iob_key(&o, "a"); { uint32_t w = IOS_OBJECT | IOS_END | 0; memcpy(o.b + o.n, &w, 4); o.n += 4; }
	assert(ior_parse(o.b, o.n) == NULL);
	for (int i = 0; i < 200000; i++) {		/* and random XML */
		static const char *bit[] = { "<dict>", "</dict>", "<key>k</key>", "<string>", "</string>", "<array>", "</array>", "<true/>", "<integer>0x1", "<", ">", "/" };
		char x[256] = "";

		for (int k = rand() % 14; k > 0; k--) strcat(x, bit[rand() % 12]);
		ior_tree_free(ior_parse_xml(x, strlen(x)));
	}
	assert(ior_terminate(2, gone, 16) == 3 && ior_by_key(100) == NULL && ior_by_id(gone[2]) != NULL);
	ior_reset();
	puts("ioreg_test: ok");
	return (0);
}
