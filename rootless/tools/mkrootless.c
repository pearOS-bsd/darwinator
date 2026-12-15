/*
 * mkrootless: put the protection marks of a rootless.conf on a system, the job
 * of the macOS installer.  The file has the format of
 * /System/Library/Sandbox/rootless.conf:
 *	label<tabs>path		protected; the label names an entitlement
 *	      <tabs>path	protected
 *	*     <tabs>path	exception, not protected
 * "dir/(star)" means every object inside dir.  The rule of the longest path
 * wins.  Parents of protected paths are marked "sunlnk".
 *
 * mkrootless [-nu] [-r root] rootless.conf [path ...]
 *
 * With paths (inside the root) only those trees are walked: after an update a new object in a
 * protected directory takes the mark the configuration gives it (the policy cannot do it by itself).
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/param.h>
#include <sys/extattr.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <fnmatch.h>
#include <fts.h>
#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../csr.h"

struct rule {
	char label[64];
	char path[PATH_MAX];
};

static struct rule *rules;
static int nrules;
static int nflag, uflag, failed, onlymissing;

/* the rule of a path (relative to the root), inherited from its parents */
static const struct rule *
lookup(const char *path)
{
	char p[PATH_MAX], *slash;
	int i;

	strlcpy(p, path, sizeof(p));
	for (;;) {
		for (i = 0; i < nrules; i++)
			if (strcmp(rules[i].path, p) == 0)
				return (&rules[i]);
		for (i = 0; i < nrules; i++)
			if (strchr(rules[i].path, '*') != NULL &&
			    fnmatch(rules[i].path, p, FNM_PATHNAME) == 0)
				return (&rules[i]);
		slash = strrchr(p, '/');
		if (slash == NULL || slash == p)
			return (NULL);
		*slash = '\0';
	}
}

static void
mark(const char *file, const char *name, const char *value)
{
	if (onlymissing && extattr_get_link(file, EXTATTR_NAMESPACE_SYSTEM, name, NULL, 0) >= 0)
		return;
	if (nflag) {
		printf("%s %s %s=%s\n", uflag ? "unmark" : "mark", file, name, value);
		return;
	}
	if (uflag) {
		if (extattr_delete_link(file, EXTATTR_NAMESPACE_SYSTEM, name) != 0 &&
		    errno != ENOATTR && errno != EOPNOTSUPP)
			warn("%s", file), failed = 1;
	} else if (extattr_set_link(file, EXTATTR_NAMESPACE_SYSTEM, name, value,
	    strlen(value)) < 0) {
		/* a mounted FAT volume (the ESP) has no attributes */
		if (errno == EOPNOTSUPP)
			warnx("%s: this file system cannot be protected", file);
		else
			warn("%s", file), failed = 1;
	}
}

/* mark everything the rules name (paths given: only those trees); with -w only what has no mark yet */
static void
walk(int argc, char **argv, int first, const char *root, size_t rootlen)
{
	char full[PATH_MAX], *s;
	int i;
	size_t g;

	for (i = first + 1; i < argc; i++) {
		char *paths[2] = { full, NULL };
		FTS *fts;
		FTSENT *ent;

		snprintf(full, sizeof(full), "%.*s%s", (int)rootlen, root, argv[i]);
		if ((fts = fts_open(paths, FTS_PHYSICAL | FTS_XDEV, NULL)) == NULL)
			err(1, "%s", full);
		while ((ent = fts_read(fts)) != NULL) {
			const struct rule *r;

			if (ent->fts_info == FTS_DP || ent->fts_info == FTS_ERR || ent->fts_info == FTS_NS)
				continue;
			r = lookup(ent->fts_path + rootlen);
			if (r != NULL && strcmp(r->label, "*") != 0)
				mark(ent->fts_accpath, ROOTLESS_XATTR, r->label);
		}
		fts_close(fts);
	}
	for (i = 0; argc - first == 1 && i < nrules; i++) {
		glob_t gl;

		if (strcmp(rules[i].label, "*") == 0)
			continue;
		snprintf(full, sizeof(full), "%.*s%s", (int)rootlen, root, rules[i].path);
		if (glob(full, 0, NULL, &gl) != 0)
			continue;
		for (g = 0; g < gl.gl_pathc; g++) {
			char *paths[2] = { gl.gl_pathv[g], NULL };
			FTS *fts;
			FTSENT *ent;

			if ((fts = fts_open(paths, FTS_PHYSICAL | FTS_XDEV, NULL)) == NULL)
				err(1, "%s", paths[0]);
			while ((ent = fts_read(fts)) != NULL) {
				const struct rule *r;

				if (ent->fts_info == FTS_DP || ent->fts_info == FTS_ERR)
					continue;
				r = lookup(ent->fts_path + rootlen);
				if (r != NULL && strcmp(r->label, "*") != 0)
					mark(ent->fts_accpath, ROOTLESS_XATTR, r->label);
			}
			fts_close(fts);
			/* the parents, up to but without the root */
			strlcpy(full, gl.gl_pathv[g], sizeof(full));
			while ((s = strrchr(full, '/')) != NULL && s > full + rootlen) {
				*s = '\0';
				mark(full, ROOTLESS_XATTR_SUNLNK, "");
			}
		}
		globfree(&gl);
	}
}

int
main(int argc, char **argv)
{
	const char *root = "";
	char line[PATH_MAX + 128], *s, *e;
	FILE *f;
	int ch, wsecs = 0;
	size_t rootlen;

	while ((ch = getopt(argc, argv, "nr:uw:")) != -1)
		switch (ch) {
		case 'n': nflag = 1; break;
		case 'r': root = optarg; break;
		case 'u': uflag = 1; break;
		case 'w': wsecs = atoi(optarg); break;
		default: goto usage;
		}
	if (argc - optind < 1)
		goto usage;
	rootlen = strlen(root);
	while (rootlen > 0 && root[rootlen - 1] == '/')
		rootlen--;
	if ((f = fopen(argv[optind], "r")) == NULL)
		err(1, "%s", argv[optind]);
	while (fgets(line, sizeof(line), f) != NULL) {
		struct rule r = { "", "" };

		line[strcspn(line, "\n")] = '\0';
		if (line[0] == '#' || (s = strchr(line, '/')) == NULL)
			continue;
		e = line;
		while (e < s && !isspace((unsigned char)*e))
			e++;
		snprintf(r.label, sizeof(r.label), "%.*s", (int)(e - line), line);
		strlcpy(r.path, s, sizeof(r.path));
		if ((rules = reallocf(rules, (nrules + 1) * sizeof(*rules))) == NULL)
			err(1, NULL);
		rules[nrules++] = r;
	}
	fclose(f);

	if (wsecs == 0) {
		walk(argc, argv, optind, root, rootlen);
		return (failed);
	}
	/* watch mode (the daemon that gives new files of a protected directory their mark, SIP.md "Inheritance"): the policy counts
	 * what was created unmarked in security.mac.rootless.unmarked; when the count moved, mark what has no mark yet */
	for (u_long seen = 0, now;; sleep(wsecs)) {
		size_t len = sizeof(now);

		if (sysctlbyname("security.mac.rootless.unmarked", &now, &len, NULL, 0) != 0)
			continue;
		if (now == seen)
			continue;
		seen = now;
		onlymissing = 1;
		walk(argc, argv, optind, root, rootlen);
	}
usage:
	fprintf(stderr, "usage: mkrootless [-nu] [-w seconds] [-r root] rootless.conf [path ...]\n");
	return (64);
}
