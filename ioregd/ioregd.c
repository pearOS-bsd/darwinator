/*
 * ioregd: publishes the hardware of the machine into darwinator's I/O Kit registry (sysctl kern.darwinator.ioreg, ioreg.h), with the classes, properties
 * and tree of a Mac: disks and partitions from GEOM, USB devices from libusb, battery and AC from ACPI, displays from DRM.  Rescans on every devd event
 * and every few seconds; what appeared is published, what left is terminated (the kernel tells the clients' notifications).  A native FreeBSD program.
 * BSD-2-Clause, pearOS.
 *	ioregd [-1] [-n]	-1: one scan and exit; -n: print, do not write
 */
#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/pciio.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <ctype.h>
#include <err.h>
#include <fcntl.h>
#include <libgeom.h>
#include <libusb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#if defined(__amd64__) || defined(__i386__)
#include <dev/acpica/acpiio.h>
#endif
#include "ioreg.h"

#define	MAXREC	512
#define	PROPMAX	4096
struct rec { struct ior_record h; uint8_t p[PROPMAX]; bool seen; };
static struct rec *cur[MAXREC], *old[MAXREC];
static int ncur, nold;
static bool dry, verbose;

static uint64_t
key_of(const char *a, const char *b)
{
	uint64_t h = 1469598103934665603ULL;
	const char *s[2] = { a, b };

	for (int i = 0; i < 2; i++)
		for (const char *p = s[i]; ; p++) {
			h = (h ^ (uint8_t)*p) * 1099511628211ULL;
			if (*p == 0) break;
		}
	h &= ~(1ULL << 63);
	return (h < IOR_KEY_PUBLISHER ? h + IOR_KEY_PUBLISHER : h);
}

/* a new record of this scan; its properties are written through *b */
static struct rec *
node(uint64_t key, uint64_t service, uint64_t usb, const char *name, const char *cls, const char *location, struct iob *b)
{
	struct rec *r;

	if (ncur == MAXREC)
		return (NULL);
	r = cur[ncur++] = calloc(1, sizeof(*r));
	r->h.magic = IOR_MAGIC; r->h.op = IOR_OP_PUBLISH; r->h.key = key;
	r->h.parent[IOR_SERVICE] = service; r->h.parent[3] = usb;
	strlcpy(r->h.name, name, sizeof(r->h.name));
	strlcpy(r->h.cls, cls, sizeof(r->h.cls));
	strlcpy(r->h.location, location != NULL ? location : "", sizeof(r->h.location));
	iob_init(b, r->p, sizeof(r->p));
	return (r);
}

/* a dictionary of the pairs added since the start: written with the count and the end mark fixed up at the end */
struct dict { struct iob *b; size_t at, last; uint32_t n; };
static void
d_open(struct dict *d, struct iob *b)
{
	d->b = b; d->n = 0; d->last = 0; d->at = b->n;
	iob_dict(b, 0, false);
}
static void
d_key(struct dict *d, const char *k)
{
	iob_key(d->b, k);
	d->n++; d->last = d->b->n;
}
static void
d_close(struct dict *d, bool last)
{
	uint32_t w;

	if (d->b->overflow)
		return;
	if (d->last != 0) {
		memcpy(&w, d->b->b + d->last, 4); w |= IOS_END; memcpy(d->b->b + d->last, &w, 4);
	}
	w = IOS_DICT | d->n | (last ? IOS_END : 0);
	memcpy(d->b->b + d->at, &w, 4);
}
static void d_str(struct dict *d, const char *k, const char *v) { d_key(d, k); iob_str(d->b, v, false); }
static void d_num(struct dict *d, const char *k, uint64_t v, int bits) { d_key(d, k); iob_num(d->b, v, bits, false); }
static void d_bool(struct dict *d, const char *k, bool v) { d_key(d, k); iob_bool(d->b, v, false); }
static void d_data(struct dict *d, const char *k, const void *v, size_t n) { d_key(d, k); iob_data(d->b, v, n, false); }
static void end(struct rec *r, struct iob *b) { if (r != NULL) r->h.plen = b->overflow ? 0 : (uint32_t)b->n; }

/* ---- disks: GEOM ---- */

static const char *
conf(struct gconf *c, const char *name)
{
	struct gconfig *g;

	LIST_FOREACH(g, c, lg_config)
		if (strcmp(g->lg_name, name) == 0)
			return (g->lg_val != NULL ? g->lg_val : "");
	return ("");
}

static void
upper(char *out, size_t n, const char *s)
{
	size_t i;

	for (i = 0; i + 1 < n && s[i] != 0; i++)
		out[i] = toupper((unsigned char)s[i]);
	out[i] = 0;
}

/* diskN of a whole disk: the alias of the pearOS kernel (/dev/diskN -> ada0), else a number kept while the disk is there (3 is the system container) */
static int
disk_unit(const char *dev)
{
	static char names[64][32];
	char link[64], to[64];
	int i, free_unit = -1;

	for (i = 0; i < 64; i++) {
		ssize_t n;

		snprintf(link, sizeof(link), "/dev/disk%d", i);
		if ((n = readlink(link, to, sizeof(to) - 1)) > 0) {
			to[n] = 0;
			if (strcmp(strrchr(to, '/') != NULL ? strrchr(to, '/') + 1 : to, dev) == 0)
				return (i);
		}
	}
	for (i = 0; i < 64; i++) {
		if (strcmp(names[i], dev) == 0)
			return (i);
		if (names[i][0] == 0 && i != 3 && free_unit < 0)
			free_unit = i;
	}
	if (free_unit >= 0)
		strlcpy(names[free_unit], dev, sizeof(names[0]));
	return (free_unit);
}

static void
media(uint64_t key, uint64_t parent, const char *name, const char *location, const char *dev, const char *bsd, int unit, const char *content,
    uint64_t size, uint32_t block, bool whole, bool leaf, bool removable, bool ejectable, bool writable, const char *uuid, int index)
{
	struct iob b;
	struct dict d, icon;
	struct stat sb;
	char path[64];
	struct rec *r = node(key, parent, 0, name, "IOMedia", location, &b);

	if (r == NULL)
		return;
	snprintf(path, sizeof(path), "/dev/%s", dev);
	if (stat(path, &sb) == 0)
		r->h.rdev = sb.st_rdev;
	d_open(&d, &b);
	d_str(&d, "BSD Name", bsd);
	d_num(&d, "BSD Unit", unit, 32);
	d_str(&d, "Content", content);
	d_str(&d, "Content Hint", content);
	d_num(&d, "Size", size, 64);
	d_num(&d, "Preferred Block Size", block, 64);
	d_bool(&d, "Whole", whole);
	d_bool(&d, "Leaf", leaf);
	d_bool(&d, "Removable", removable);
	d_bool(&d, "Ejectable", ejectable);
	d_bool(&d, "Writable", writable);
	d_bool(&d, "Open", false);
	if (uuid != NULL && uuid[0] != 0)
		d_str(&d, "UUID", uuid);
	if (index > 0)
		d_num(&d, "Partition ID", index, 32);
	d_key(&d, "IOMediaIcon");
	d_open(&icon, &b);
	d_str(&icon, "CFBundleIdentifier", "com.apple.iokit.IOStorageFamily");
	d_str(&icon, "IOBundleResourceFile", removable ? "Removable.icns" : "Internal.icns");
	d_close(&icon, false);
	d_close(&d, true);
	end(r, &b);
}

static struct ggeom *
part_of(struct gmesh *mesh, const char *provider)
{
	struct gclass *cl;
	struct ggeom *g;

	LIST_FOREACH(cl, &mesh->lg_class, lg_class)
		if (strcmp(cl->lg_name, "PART") == 0)
			LIST_FOREACH(g, &cl->lg_geom, lg_geom)
				if (strcmp(g->lg_name, provider) == 0)
					return (g);
	return (NULL);
}

/* the partition scheme of a provider and its media (a BSD label inside a slice goes one level down) */
static void
partitions(struct gmesh *mesh, const char *dev, uint64_t parent, const char *bsd, int unit, bool removable, bool ejectable, bool writable, int depth)
{
	struct ggeom *g = part_of(mesh, dev);
	struct gprovider *p;
	struct iob b;
	struct dict d;
	struct rec *r;
	const char *scheme;
	uint64_t skey;
	bool gpt;

	if (g == NULL || depth > 2)
		return;
	scheme = conf(&g->lg_config, "scheme");
	if (depth > 0 && strcmp(scheme, "BSD") != 0)
		return;		/* inside a partition only a BSD label counts: the boot sector of a FAT volume looks like an MBR */
	gpt = strcmp(scheme, "GPT") == 0;
	skey = key_of("scheme", dev);
	r = node(skey, parent, 0, gpt ? "IOGUIDPartitionScheme" : "IOFDiskPartitionScheme", gpt ? "IOGUIDPartitionScheme" : "IOFDiskPartitionScheme", NULL, &b);
	d_open(&d, &b);
	d_str(&d, "IOClass", gpt ? "IOGUIDPartitionScheme" : "IOFDiskPartitionScheme");
	d_str(&d, "IOProviderClass", "IOMedia");
	d_str(&d, "Content Mask", gpt ? "GUID_partition_scheme" : "FDisk_partition_scheme");
	d_close(&d, true);
	end(r, &b);
	LIST_FOREACH(p, &g->lg_provider, lg_provider) {
		const char *raw = conf(&p->lg_config, "rawtype"), *label = conf(&p->lg_config, "label");
		char content[64], uuid[64], sub[48], loc[16], name[128];
		int index = atoi(conf(&p->lg_config, "index"));

		if (index <= 0)
			continue;
		upper(content, sizeof(content), raw[0] != 0 ? raw : conf(&p->lg_config, "type"));
		upper(uuid, sizeof(uuid), conf(&p->lg_config, "rawuuid"));
		snprintf(sub, sizeof(sub), "%ss%d", bsd, index);
		snprintf(loc, sizeof(loc), "%d", index);
		if (label[0] != 0 && strcmp(label, "(null)") != 0)
			strlcpy(name, label, sizeof(name));
		else
			snprintf(name, sizeof(name), "Untitled %d", index);
		media(key_of("media", p->lg_name), skey, name, loc, p->lg_name, sub, unit, content, p->lg_mediasize, p->lg_sectorsize,
		    false, part_of(mesh, p->lg_name) == NULL, removable, ejectable, writable, uuid, index);
		partitions(mesh, p->lg_name, key_of("media", p->lg_name), sub, unit, removable, ejectable, writable, depth + 1);
	}
}

static void
scan_disks(void)
{
	struct gmesh mesh;
	struct gclass *cl;
	struct ggeom *g;
	struct gprovider *p;

	if (geom_gettree(&mesh) != 0)
		return;
	LIST_FOREACH(cl, &mesh.lg_class, lg_class) {
		bool md = strcmp(cl->lg_name, "MD") == 0;

		if (!md && strcmp(cl->lg_name, "DISK") != 0)
			continue;
		LIST_FOREACH(g, &cl->lg_geom, lg_geom)
			LIST_FOREACH(p, &g->lg_provider, lg_provider) {
				const char *dev = p->lg_name, *descr = conf(&p->lg_config, "descr"), *ident = conf(&p->lg_config, "ident"), *rate = conf(&p->lg_config, "rotationrate");
				bool cd = strncmp(dev, "cd", 2) == 0, usb = false, removable, writable;
				const char *bus, *where;
				char name[128], bsd[16], dname[160], oid[64], parent[64];
				struct iob b;
				struct dict d, c;
				struct rec *r;
				struct ggeom *pg;
				uint64_t dkey, drv, mkey;
				size_t len = sizeof(parent) - 1;
				int unit;

				if (p->lg_mediasize == 0 || (unit = disk_unit(dev)) < 0)
					continue;
				if (strncmp(dev, "da", 2) == 0) {	/* a SCSI disk: on USB when its simulator is umass */
					snprintf(oid, sizeof(oid), "dev.umass.0.%%driver");
					usb = sysctlbyname(oid, parent, &len, NULL, 0) == 0;
				}
				bus = md ? "Virtual Interface" : usb ? "USB" : strncmp(dev, "ada", 3) == 0 ? "SATA" : cd ? "ATAPI" :
				    strncmp(dev, "nda", 3) == 0 || strncmp(dev, "nvd", 3) == 0 ? "PCI-Express" : strncmp(dev, "vtbd", 4) == 0 ? "Virtual Interface" :
				    strncmp(dev, "mmcsd", 5) == 0 ? "Secure Digital" : "SCSI";
				where = md ? "File" : usb ? "External" : "Internal";
				removable = usb || cd || strncmp(dev, "mmcsd", 5) == 0;
				writable = !cd;
				strlcpy(name, descr[0] != 0 && strcmp(descr, "(null)") != 0 ? descr : md ? "Disk Image" : "Disk", sizeof(name));
				snprintf(bsd, sizeof(bsd), "disk%d", unit);
				dkey = key_of("disk", dev); drv = key_of("driver", dev); mkey = key_of("media", dev);
				r = node(dkey, IOR_KEY_PLATFORM, 0, name, "IOBlockStorageDevice", NULL, &b);
				d_open(&d, &b);
				d_str(&d, "device-type", "Generic");
				d_key(&d, "Device Characteristics");
				d_open(&c, &b);
				d_str(&c, "Product Name", name);
				if (ident[0] != 0 && strcmp(ident, "(null)") != 0)
					d_str(&c, "Serial Number", ident);
				d_num(&c, "Physical Block Size", p->lg_stripesize > p->lg_sectorsize ? p->lg_stripesize : p->lg_sectorsize, 32);
				d_num(&c, "Logical Block Size", p->lg_sectorsize, 32);
				if (rate[0] != 0 && strcmp(rate, "unknown") != 0)
					d_str(&c, "Medium Type", strcmp(rate, "0") == 0 ? "Solid State" : "Rotational");
				d_close(&c, false);
				d_key(&d, "Protocol Characteristics");
				d_open(&c, &b);
				d_str(&c, "Physical Interconnect", bus);
				d_str(&c, "Physical Interconnect Location", where);
				d_close(&c, false);
				d_close(&d, true);
				end(r, &b);
				r = node(drv, dkey, 0, "IOBlockStorageDriver", "IOBlockStorageDriver", NULL, &b);
				d_open(&d, &b);
				d_str(&d, "IOClass", "IOBlockStorageDriver");
				d_str(&d, "IOProviderClass", "IOBlockStorageDevice");
				d_close(&d, true);
				end(r, &b);
				pg = part_of(&mesh, dev);
				snprintf(dname, sizeof(dname), "%s Media", name);
				media(mkey, drv, dname, NULL, dev, bsd, unit, pg == NULL ? "" : strcmp(conf(&pg->lg_config, "scheme"), "GPT") == 0 ?
				    "GUID_partition_scheme" : "FDisk_partition_scheme", p->lg_mediasize, p->lg_sectorsize, true, pg == NULL,
				    removable, removable, writable, NULL, 0);
				partitions(&mesh, dev, mkey, bsd, unit, removable, removable, writable, 0);
			}
	}
	geom_deletetree(&mesh);
}

/* ---- USB: libusb ---- */

static uint64_t
usb_controller(int bus)
{
	char oid[48], drv[32], name[40];
	size_t len = sizeof(drv) - 1;
	const char *cls;
	struct iob b;
	struct dict d;
	struct rec *r;
	uint64_t key;

	snprintf(name, sizeof(name), "usbus%d", bus);
	key = key_of("usbctl", name);
	for (int i = 0; i < ncur; i++)
		if (cur[i]->h.key == key)
			return (key);
	snprintf(oid, sizeof(oid), "dev.usbus.%d.%%parent", bus);
	if (sysctlbyname(oid, drv, &len, NULL, 0) != 0)
		len = 0;
	drv[len] = 0;
	cls = strncmp(drv, "xhci", 4) == 0 ? "AppleUSBXHCIPCI" : strncmp(drv, "ehci", 4) == 0 ? "AppleUSBEHCIPCI" :
	    strncmp(drv, "uhci", 4) == 0 ? "AppleUSBUHCIPCI" : strncmp(drv, "ohci", 4) == 0 ? "AppleUSBOHCIPCI" : "AppleUSBHostController";
	r = node(key, IOR_KEY_PLATFORM, 1 /* Root */, cls, cls, NULL, &b);
	d_open(&d, &b);
	d_str(&d, "IOClass", cls);
	d_num(&d, "locationID", (uint32_t)bus << 24, 32);
	d_close(&d, true);
	end(r, &b);
	return (key);
}

static uint32_t
location_id(int bus, const uint8_t *ports, int n)
{
	uint32_t l = (uint32_t)bus << 24;

	for (int i = 0; i < n && i < 6; i++)
		l |= (uint32_t)(ports[i] & 0xf) << (20 - 4 * i);
	return (l);
}

static void
scan_usb(libusb_context *ctx)
{
	libusb_device **list;
	ssize_t n = libusb_get_device_list(ctx, &list);

	/* in the order of the depth: a hub before what is behind it */
	for (int depth = 1; depth <= 7; depth++)
		for (ssize_t i = 0; i < n; i++) {
			struct libusb_device_descriptor dd;
			struct libusb_config_descriptor *cfg;
			libusb_device_handle *h = NULL;
			char product[128] = "", vendor[128] = "", serial[128] = "", loc[16], ident[64];
			uint8_t ports[8];
			int np = libusb_get_port_numbers(list[i], ports, sizeof(ports)), bus = libusb_get_bus_number(list[i]), speed;
			static const uint64_t bps[] = { 0, 1500000, 12000000, 480000000, 5000000000ULL, 10000000000ULL };
			struct iob b;
			struct dict d;
			struct rec *r;
			uint64_t ctl, parent, key;
			uint32_t lid;

			if (np != depth || libusb_get_device_descriptor(list[i], &dd) != 0)
				continue;
			if (libusb_get_device_address(list[i]) == 1 && dd.bDeviceClass == 9)
				continue;		/* the root hub is the controller itself, as on a Mac */
			ctl = usb_controller(bus);
			lid = location_id(bus, ports, np);
			snprintf(ident, sizeof(ident), "%08x:%04x:%04x:%d", lid, dd.idVendor, dd.idProduct, libusb_get_device_address(list[i]));
			key = key_of("usb", ident);
			parent = ctl;
			if (np > 1) {			/* the hub one level up */
				char want[16];

				snprintf(want, sizeof(want), "%08x", location_id(bus, ports, np - 1));
				for (int k = 0; k < ncur; k++)
					if (strcmp(cur[k]->h.cls, "IOUSBHostDevice") == 0 && strcmp(cur[k]->h.location, want) == 0)
						parent = cur[k]->h.key;
			}
			speed = libusb_get_device_speed(list[i]);
			if (speed < 0 || speed > 5) speed = 0;
			if (libusb_open(list[i], &h) == 0) {
				if (dd.iProduct) (void)libusb_get_string_descriptor_ascii(h, dd.iProduct, (unsigned char *)product, sizeof(product));
				if (dd.iManufacturer) (void)libusb_get_string_descriptor_ascii(h, dd.iManufacturer, (unsigned char *)vendor, sizeof(vendor));
				if (dd.iSerialNumber) (void)libusb_get_string_descriptor_ascii(h, dd.iSerialNumber, (unsigned char *)serial, sizeof(serial));
				libusb_close(h);
			}
			snprintf(loc, sizeof(loc), "%08x", lid);
			r = node(key, parent, parent == ctl ? ctl : parent, product[0] != 0 ? product : "IOUSBHostDevice", "IOUSBHostDevice", loc, &b);
			d_open(&d, &b);
			d_num(&d, "idVendor", dd.idVendor, 16);
			d_num(&d, "idProduct", dd.idProduct, 16);
			d_num(&d, "bcdDevice", dd.bcdDevice, 16);
			d_num(&d, "bcdUSB", dd.bcdUSB, 16);
			d_num(&d, "bDeviceClass", dd.bDeviceClass, 8);
			d_num(&d, "bDeviceSubClass", dd.bDeviceSubClass, 8);
			d_num(&d, "bDeviceProtocol", dd.bDeviceProtocol, 8);
			d_num(&d, "bMaxPacketSize0", dd.bMaxPacketSize0, 8);
			d_num(&d, "bNumConfigurations", dd.bNumConfigurations, 8);
			d_num(&d, "iManufacturer", dd.iManufacturer, 8);
			d_num(&d, "iProduct", dd.iProduct, 8);
			d_num(&d, "iSerialNumber", dd.iSerialNumber, 8);
			d_num(&d, "locationID", lid, 32);
			d_num(&d, "USB Address", libusb_get_device_address(list[i]), 32);
			d_num(&d, "kUSBAddress", libusb_get_device_address(list[i]), 32);
			d_num(&d, "Device Speed", speed > 0 ? speed - 1 : 0, 32);
			d_num(&d, "USBSpeed", speed, 32);
			d_num(&d, "UsbLinkSpeed", bps[speed], 64);
			if (product[0] != 0) { d_str(&d, "USB Product Name", product); d_str(&d, "kUSBProductString", product); }
			if (vendor[0] != 0) { d_str(&d, "USB Vendor Name", vendor); d_str(&d, "kUSBVendorString", vendor); }
			if (serial[0] != 0) { d_str(&d, "USB Serial Number", serial); d_str(&d, "kUSBSerialNumberString", serial); }
			if (libusb_get_active_config_descriptor(list[i], &cfg) != 0)
				cfg = NULL;
			if (cfg != NULL)
				d_num(&d, "kUSBCurrentConfiguration", cfg->bConfigurationValue, 8);
			d_close(&d, true);
			end(r, &b);
			for (int k = 0; cfg != NULL && k < cfg->bNumInterfaces; k++) {
				const struct libusb_interface_descriptor *id;
				char iname[64], num[8];

				if (cfg->interface[k].num_altsetting < 1)
					continue;
				id = &cfg->interface[k].altsetting[0];
				snprintf(iname, sizeof(iname), "%s/%d", ident, id->bInterfaceNumber);
				snprintf(num, sizeof(num), "%x", id->bInterfaceNumber);
				r = node(key_of("usbif", iname), key, 0, "IOUSBHostInterface", "IOUSBHostInterface", num, &b);
				d_open(&d, &b);
				d_num(&d, "bInterfaceNumber", id->bInterfaceNumber, 8);
				d_num(&d, "bAlternateSetting", id->bAlternateSetting, 8);
				d_num(&d, "bInterfaceClass", id->bInterfaceClass, 8);
				d_num(&d, "bInterfaceSubClass", id->bInterfaceSubClass, 8);
				d_num(&d, "bInterfaceProtocol", id->bInterfaceProtocol, 8);
				d_num(&d, "bNumEndpoints", id->bNumEndpoints, 8);
				d_num(&d, "iInterface", id->iInterface, 8);
				d_num(&d, "bConfigurationValue", cfg->bConfigurationValue, 8);
				d_num(&d, "idVendor", dd.idVendor, 16);
				d_num(&d, "idProduct", dd.idProduct, 16);
				d_num(&d, "bcdDevice", dd.bcdDevice, 16);
				d_num(&d, "locationID", lid, 32);
				d_close(&d, true);
				end(r, &b);
			}
			if (cfg != NULL)
				libusb_free_config_descriptor(cfg);
		}
	if (n >= 0)
		libusb_free_device_list(list, 1);
}

/* ---- PCI: /dev/pci ---- */

/* IOPCIDevice nodes with the properties programs read (vendor-id, device-id, class-code ... as 4 bytes, little endian), all below the one host bridge (a Mac nests
 * what is behind a PCI bridge below the bridge) */
static void
scan_pci(void)
{
	static struct pci_conf conf[256];
	struct pci_conf_io pc;
	struct iob b;
	struct dict d;
	struct rec *r;
	uint64_t bridge = key_of("pci", "host");
	int fd;

	if ((fd = open("/dev/pci", O_RDONLY | O_CLOEXEC)) < 0)
		return;
	memset(&pc, 0, sizeof(pc));
	pc.match_buf_len = sizeof(conf);
	pc.matches = conf;
	if (ioctl(fd, PCIOCGETCONF, &pc) != 0 || pc.status == PCI_GETCONF_ERROR) {
		close(fd);
		return;
	}
	close(fd);
	if (pc.num_matches == 0)
		return;
	r = node(bridge, IOR_KEY_PLATFORM, 0, "AppleACPIPCI", "IOPCIBridge", NULL, &b);
	d_open(&d, &b);
	d_str(&d, "IOClass", "AppleACPIPCI");
	d_close(&d, true);
	end(r, &b);
	for (u_int i = 0; i < pc.num_matches; i++) {
		const struct pci_conf *c = &conf[i];
		uint32_t w[6] = { c->pc_vendor, c->pc_device, (uint32_t)c->pc_class << 16 | c->pc_subclass << 8 | c->pc_progif, c->pc_revid, c->pc_subvendor, c->pc_subdevice };
		static const char *const key[6] = { "vendor-id", "device-id", "class-code", "revision-id", "subsystem-vendor-id", "subsystem-id" };
		char ioname[32], loc[16], debug[24], id[32], cls[24], compat[64];
		const char *name;
		size_t n1, n2;

		snprintf(ioname, sizeof(ioname), "pci%x,%x", c->pc_vendor, c->pc_device);
		name = c->pc_class == 3 ? "display" : c->pc_class == 6 && c->pc_subclass == 4 ? "pci-bridge" : ioname;
		if (c->pc_sel.pc_func == 0)
			snprintf(loc, sizeof(loc), "%X", c->pc_sel.pc_dev);
		else
			snprintf(loc, sizeof(loc), "%X,%X", c->pc_sel.pc_dev, c->pc_sel.pc_func);
		snprintf(debug, sizeof(debug), "%d:%d:%d", c->pc_sel.pc_bus, c->pc_sel.pc_dev, c->pc_sel.pc_func);
		snprintf(id, sizeof(id), "%d:%s", c->pc_sel.pc_domain, debug);
		r = node(key_of("pcidev", id), bridge, 0, name, "IOPCIDevice", loc, &b);
		d_open(&d, &b);
		for (int k = 0; k < 6; k++)
			d_data(&d, key[k], &w[k], 4);
		d_str(&d, "IOName", name);
		d_data(&d, "name", name, strlen(name) + 1);
		snprintf(cls, sizeof(cls), "pciclass,%06x", w[2]);
		n1 = strlen(ioname) + 1; n2 = strlen(cls) + 1;
		memcpy(compat, ioname, n1); memcpy(compat + n1, cls, n2);
		d_data(&d, "compatible", compat, n1 + n2);
		d_str(&d, "pcidebug", debug);
		d_close(&d, true);
		end(r, &b);
	}
}

/* ---- battery and AC: ACPI ---- */

static void
scan_power(void)
{
#if defined(__amd64__) || defined(__i386__)
	union acpi_battery_ioctl_arg a;
	int fd, units = 0, ac = 1;
	size_t len = sizeof(units);
	struct iob b;
	struct dict d;
	struct rec *r;

	if (sysctlbyname("hw.acpi.battery.units", &units, &len, NULL, 0) != 0 || units <= 0 || (fd = open("/dev/acpi", O_RDONLY | O_CLOEXEC)) < 0)
		return;			/* a machine without a battery has no AppleSmartBattery, as a desktop Mac */
	len = sizeof(ac);
	(void)sysctlbyname("hw.acpi.acline", &ac, &len, NULL, 0);
	for (int u = 0; u < units && u < 4; u++) {
		struct acpi_bix bix;
		struct acpi_bst bst;
		uint64_t design, full, now, rate, volt;
		bool charging, discharging, mw;
		char num[8];
		int pct, mins = 0;

		memset(&a, 0, sizeof(a)); a.unit = u;
		if (ioctl(fd, ACPIIO_BATT_GET_BIX, &a) != 0) continue;
		bix = a.bix;
		memset(&a, 0, sizeof(a)); a.unit = u;
		if (ioctl(fd, ACPIIO_BATT_GET_BST, &a) != 0) continue;
		bst = a.bst;
		if (bst.state == ACPI_BATT_STAT_NOT_PRESENT) continue;
		mw = bix.units == 0;			/* 0: mW and mWh, 1: mA and mAh; a Mac says mAh */
		volt = bst.volt != 0 && bst.volt != 0xffffffff ? bst.volt : bix.dvol;
		if (volt == 0) volt = 1;
#define	MAH(x)	((x) == 0xffffffff ? 0 : mw ? (uint64_t)(x) * 1000 / (bix.dvol != 0 && bix.dvol != 0xffffffff ? bix.dvol : volt) : (uint64_t)(x))
		design = MAH(bix.dcap); full = MAH(bix.lfcap); now = MAH(bst.cap); rate = MAH(bst.rate);
		charging = (bst.state & ACPI_BATT_STAT_CHARGING) != 0;
		discharging = (bst.state & ACPI_BATT_STAT_DISCHARG) != 0;
		pct = full != 0 ? (int)MIN(100, (now * 100 + full / 2) / full) : 0;
		if (rate != 0 && discharging) mins = (int)(now * 60 / rate);
		if (rate != 0 && charging && full > now) mins = (int)((full - now) * 60 / rate);
		r = node(key_of("battery", "manager"), IOR_KEY_PLATFORM, 0, "AppleSmartBatteryManager", "AppleSmartBatteryManager", NULL, &b);
		if (u == 0 && r != NULL) { d_open(&d, &b); d_close(&d, true); end(r, &b); }
		else if (r != NULL) free(cur[--ncur]);
		snprintf(num, sizeof(num), "%d", u);
		r = node(key_of("battery", num), key_of("battery", "manager"), 0, "AppleSmartBattery", "AppleSmartBattery", NULL, &b);
		d_open(&d, &b);
		d_bool(&d, "BatteryInstalled", true);
		d_bool(&d, "ExternalConnected", ac != 0);
		d_bool(&d, "IsCharging", charging);
		d_bool(&d, "FullyCharged", !charging && !discharging && pct >= 95);
		d_num(&d, "CurrentCapacity", pct, 32);
		d_num(&d, "MaxCapacity", 100, 32);
		d_num(&d, "AppleRawCurrentCapacity", now, 32);
		d_num(&d, "AppleRawMaxCapacity", full, 32);
		d_num(&d, "DesignCapacity", design, 32);
		d_num(&d, "Voltage", volt, 32);
		d_num(&d, "Amperage", discharging ? (uint64_t)-(int64_t)rate : rate, 64);
		d_num(&d, "InstantAmperage", discharging ? (uint64_t)-(int64_t)rate : rate, 64);
		d_num(&d, "TimeRemaining", mins, 32);
		d_num(&d, "AvgTimeToEmpty", discharging && mins ? mins : 65535, 32);
		d_num(&d, "AvgTimeToFull", charging && mins ? mins : 65535, 32);
		if (bix.cycles != 0xffffffff) d_num(&d, "CycleCount", bix.cycles, 32);
		if (bix.serial[0] != 0) d_str(&d, "Serial", bix.serial);
		if (bix.model[0] != 0) d_str(&d, "DeviceName", bix.model);
		if (bix.oeminfo[0] != 0) d_str(&d, "Manufacturer", bix.oeminfo);
		d_close(&d, true);
		end(r, &b);
	}
	close(fd);
#endif
}

/* ---- displays: the connectors of DRM and their EDID (the structures of drm_mode.h, MIT) ---- */

struct drm_res { uint64_t fb, crtc, connector, encoder; uint32_t nfb, ncrtc, nconnector, nencoder, minw, maxw, minh, maxh; };
struct drm_conn { uint64_t encoders, modes, props, values; uint32_t nmodes, nprops, nencoders, encoder, id, type, type_id, connection, mm_w, mm_h, subpixel, pad; };
struct drm_prop { uint64_t values, blobs; uint32_t id, flags; char name[32]; uint32_t nvalues, nblobs; };
struct drm_blob { uint32_t id, length; uint64_t data; };
#define	DRM_GETRESOURCES	_IOWR('d', 0xA0, struct drm_res)
#define	DRM_GETCONNECTOR	_IOWR('d', 0xA7, struct drm_conn)
#define	DRM_GETPROPERTY		_IOWR('d', 0xAA, struct drm_prop)
#define	DRM_GETPROPBLOB		_IOWR('d', 0xAC, struct drm_blob)

static void
display(const char *ident, int index, const uint8_t *edid, int len)
{
	char name[16] = "", num[64], loc[8];
	struct iob b;
	struct dict d, names;
	struct rec *r;
	uint64_t conn;

	for (int off = 54; off + 18 <= 126; off += 18)		/* the descriptor 0xfc is the monitor's name */
		if (edid[off] == 0 && edid[off + 1] == 0 && edid[off + 3] == 0xfc) {
			int i;

			for (i = 0; i < 13 && edid[off + 5 + i] != '\n'; i++)
				name[i] = edid[off + 5 + i];
			name[i] = 0;
		}
	snprintf(loc, sizeof(loc), "%d", index);
	snprintf(num, sizeof(num), "display%d", index);
	conn = key_of("connect", ident);
	r = node(conn, IOR_KEY_GPU, 0, num, "IODisplayConnect", NULL, &b);
	d_open(&d, &b); d_close(&d, true); end(r, &b);
	r = node(key_of("display", ident), conn, 0, "AppleDisplay", "AppleDisplay", loc, &b);
	d_open(&d, &b);
	d_str(&d, "IOClass", "AppleDisplay");
	d_str(&d, "IOProviderClass", "IODisplayConnect");
	d_num(&d, "DisplayVendorID", (uint32_t)edid[8] << 8 | edid[9], 32);
	d_num(&d, "DisplayProductID", (uint32_t)edid[11] << 8 | edid[10], 32);
	d_num(&d, "DisplaySerialNumber", (uint32_t)edid[15] << 24 | (uint32_t)edid[14] << 16 | (uint32_t)edid[13] << 8 | edid[12], 32);
	d_data(&d, "IODisplayEDID", edid, len);
	if (name[0] != 0) {
		d_key(&d, "DisplayProductName");
		d_open(&names, &b);
		d_str(&names, "en_US", name);
		d_close(&names, false);
	}
	d_close(&d, true);
	end(r, &b);
}

static void
scan_displays(void)
{
	int index = 0;

	for (int card = 0; card < 4; card++) {
		char path[32];
		struct drm_res res;
		uint32_t ids[32];
		int fd;

		snprintf(path, sizeof(path), "/dev/dri/card%d", card);
		if ((fd = open(path, O_RDWR | O_CLOEXEC)) < 0)
			continue;
		memset(&res, 0, sizeof(res));
		if (ioctl(fd, DRM_GETRESOURCES, &res) != 0 || res.nconnector == 0) { close(fd); continue; }
		res.connector = (uintptr_t)ids; res.nconnector = MIN(res.nconnector, 32);
		res.nfb = res.ncrtc = res.nencoder = 0;
		if (ioctl(fd, DRM_GETRESOURCES, &res) != 0) { close(fd); continue; }
		for (uint32_t i = 0; i < res.nconnector && i < 32; i++) {
			struct drm_conn c;
			uint32_t props[64];
			uint64_t values[64];
			uint8_t mode[128];

			memset(&c, 0, sizeof(c));
			c.id = ids[i]; c.nmodes = 1; c.modes = (uintptr_t)mode;	/* one mode asked: no reprobe of the connector */
			if (ioctl(fd, DRM_GETCONNECTOR, &c) != 0 || c.connection != 1)
				continue;
			c.props = (uintptr_t)props; c.values = (uintptr_t)values; c.nprops = MIN(c.nprops, 64); c.nencoders = 0; c.nmodes = 1; c.modes = (uintptr_t)mode;
			if (ioctl(fd, DRM_GETCONNECTOR, &c) != 0)
				continue;
			for (uint32_t k = 0; k < c.nprops && k < 64; k++) {
				struct drm_prop p;
				struct drm_blob blob;
				uint8_t edid[512];
				char ident[32];

				memset(&p, 0, sizeof(p)); p.id = props[k];
				if (ioctl(fd, DRM_GETPROPERTY, &p) != 0 || strcmp(p.name, "EDID") != 0 || values[k] == 0)
					continue;
				blob.id = (uint32_t)values[k]; blob.length = sizeof(edid); blob.data = (uintptr_t)edid;
				if (ioctl(fd, DRM_GETPROPBLOB, &blob) != 0 || blob.length < 128 || blob.length > sizeof(edid))
					continue;
				snprintf(ident, sizeof(ident), "%d/%u", card, ids[i]);
				display(ident, index++, edid, blob.length);
			}
		}
		close(fd);
	}
}

/* ---- publishing ---- */

static bool
record_write(const struct ior_record *h, const void *props)
{
	uint8_t buf[sizeof(*h) + PROPMAX];

	memcpy(buf, h, sizeof(*h));
	if (h->plen)
		memcpy(buf + sizeof(*h), props, h->plen);
	if (dry)
		return (true);
	if (sysctlbyname("kern.darwinator.ioreg", NULL, NULL, buf, sizeof(*h) + h->plen) != 0) {
		syslog(LOG_WARNING, "publishing %s: %m", h->name);
		return (false);
	}
	return (true);
}

static void
scan(libusb_context *usb)
{
	ncur = 0;
	scan_disks();
	scan_pci();
	if (usb != NULL)
		scan_usb(usb);
	scan_power();
	scan_displays();
	for (int i = 0; i < ncur; i++) {		/* new or changed, parents first (the order of the scan) */
		struct rec *r = cur[i], *o = NULL;

		for (int k = 0; k < nold && o == NULL; k++)
			if (old[k]->h.key == r->h.key)
				o = old[k];
		if (o != NULL)
			o->seen = true;
		if (o != NULL && memcmp(&o->h, &r->h, sizeof(r->h)) == 0 && memcmp(o->p, r->p, r->h.plen) == 0)
			continue;
		if (verbose || dry)
			printf("%s %s <%s> %s\n", o == NULL ? "+" : "*", r->h.name, r->h.cls, r->h.location);
		(void)record_write(&r->h, r->p);
		if (o != NULL && strcmp(r->h.cls, "AppleSmartBattery") == 0) {
			struct ior_record m = { .magic = IOR_MAGIC, .op = IOR_OP_MESSAGE, .key = r->h.key, .rdev = 0xe0024100u /* kIOPMMessageBatteryStatusHasChanged */ };

			(void)record_write(&m, NULL);
		}
	}
	for (int k = nold - 1; k >= 0; k--)
		if (!old[k]->seen) {
			struct ior_record t = { .magic = IOR_MAGIC, .op = IOR_OP_TERMINATE, .key = old[k]->h.key };

			if (verbose || dry)
				printf("- %s <%s>\n", old[k]->h.name, old[k]->h.cls);
			(void)record_write(&t, NULL);
		}
	{	/* a record with nothing: the kernel looks at its network interfaces again */
		struct ior_record m = { .magic = IOR_MAGIC, .op = IOR_OP_MESSAGE };

		(void)record_write(&m, NULL);
	}
	for (int k = 0; k < nold; k++)
		free(old[k]);
	memcpy(old, cur, sizeof(cur[0]) * ncur);
	nold = ncur;
	for (int k = 0; k < nold; k++)
		old[k]->seen = false;
}

static int
devd_open(void)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	int s = socket(PF_LOCAL, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);

	strlcpy(sa.sun_path, "/var/run/devd.seqpacket.pipe", sizeof(sa.sun_path));
	if (s >= 0 && connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
		close(s);
		s = -1;
	}
	return (s);
}

int
main(int argc, char **argv)
{
	libusb_context *usb = NULL;
	struct ior_record reset = { .magic = IOR_MAGIC, .op = IOR_OP_RESET };
	bool once = false;
	int c, devd;

	while ((c = getopt(argc, argv, "1nv")) != -1)
		if (c == '1') once = true;
		else if (c == 'n') dry = true;
		else if (c == 'v') verbose = true;
		else errx(1, "usage: ioregd [-1nv]");
	openlog("ioregd", LOG_PID | LOG_PERROR, LOG_DAEMON);
	if (libusb_init(&usb) != 0)
		usb = NULL;
	(void)record_write(&reset, NULL);	/* what an ioregd before this one published goes */
	devd = once ? -1 : devd_open();
	for (;;) {
		struct pollfd p;
		char ev[8192];

		scan(usb);
		if (once)
			return (0);
		fflush(stdout);
		if (devd < 0)
			devd = devd_open();
		p.fd = devd; p.events = POLLIN;
		if (poll(&p, devd >= 0 ? 1 : 0, 10000) > 0) {
			do {				/* a burst of events is one scan */
				if (recv(devd, ev, sizeof(ev), 0) <= 0) { close(devd); devd = -1; break; }
				p.revents = 0;
			} while (poll(&p, 1, 300) > 0);
		}
	}
}
