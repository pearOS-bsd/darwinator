/* bulkrace: several processes list different directories with getattrlistbulk at the same time; every record must be inside the buffer, with its name inside the record, and every listing of a
 * directory must give as many entries as the first one.  (darwinator once passed the length of a record through a global variable: two processes listing at once corrupted each other's buffers and
 * lsd died in CoreServices' NextEntryFromParent.)  Same output on a Mac:  clang bulkrace.c -o bulkrace && ./bulkrace */
#include <sys/attr.h>
#include <sys/vnode.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int list(const char *dir)	/* the number of entries; -1: a record that does not hold together */
{
	struct attrlist al;
	static char buf[8192];
	int fd = open(dir, O_RDONLY), n, i, total = 0;

	if (fd < 0) return -2;
	memset(&al, 0, sizeof al);
	al.bitmapcount = ATTR_BIT_MAP_COUNT;
	al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE;
	while ((n = getattrlistbulk(fd, &al, buf, sizeof buf, 0)) > 0) {
		char *p = buf, *end = buf + sizeof buf;

		for (i = 0; i < n; i++) {
			uint32_t len, namelen;
			int32_t off;
			char *ref;

			if (p + 4 > end) goto bad;
			memcpy(&len, p, 4);
			ref = p + 4 + sizeof(attribute_set_t);
			if (len < 4 + sizeof(attribute_set_t) + 12 || p + len > end) goto bad;
			memcpy(&off, ref, 4); memcpy(&namelen, ref + 4, 4);
			if (off < 8 || namelen == 0 || ref + off + namelen > p + len || ref[off + namelen - 1] != 0 || strlen(ref + off) != namelen - 1) goto bad;
			p += len;
		}
		total += n;
	}
	close(fd);
	return n < 0 ? -2 : total;
bad:
	close(fd);
	return -1;
}

int main(void)
{
	static const char *dirs[] = { "/usr/lib", "/usr/bin", "/System/Library/Frameworks", "/System/Library/PrivateFrameworks", "/usr/sbin", "/bin", "/usr/libexec", "/sbin" };
	int k, i, status, bad = 0;

	for (k = 0; k < 8; k++)
		if (fork() == 0) {
			int first = list(dirs[k]), r, fails = 0;

			for (i = 0; i < 60; i++)
				if ((r = list(dirs[k])) != first || r < 0) fails++;
			if (first < 0 || fails) { printf("bulkrace: %s: first listing %d, %d of 60 later ones differ\n", dirs[k], first, fails); fflush(stdout); }
			_exit(first < 0 || fails ? 1 : 0);
		}
	while (wait(&status) > 0)
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) bad++;
	printf("bulkrace: %d of 8 processes saw a wrong listing\n", bad);
	return bad != 0;
}
