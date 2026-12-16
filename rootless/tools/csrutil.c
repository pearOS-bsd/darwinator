/*
 * csrutil(8) as on macOS.  The texts and the decision between enabled, disabled
 * and "Custom Configuration" follow /usr/bin/csrutil of macOS 26.7
 * (docs/development/SIP.md, "Evidence").
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <err.h>
#include <errno.h>
#include <kenv.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../csr.h"

#define	CONF	"/boot/loader.conf.d/rootless.conf"
#define	MKROOTLESS	"/usr/libexec/mkrootless"
#define	ROOTLESS_CONF	"/System/Library/Sandbox/rootless.conf"

static const char usage_text[] =
    "usage: csrutil <command>\n"
    "Modify the System Integrity Protection configuration. All configuration changes apply to the entire machine.\n"
    "Available commands:\n\n"
    "    clear\n        Clear the existing configuration.\n"
    "    disable\n        Disable the protection on the machine. Only available in Recovery OS.\n"
    "    enable\n        Enable the protection on the machine. Only available in Recovery OS.\n"
    "    status\n        Display the current configuration.\n";

static void
status(void)
{
	u_int cfg;
	size_t len = sizeof(cfg);

	/* without the policy nothing is protected */
	if (sysctlbyname(ROOTLESS_SYSCTL_CONFIG, &cfg, &len, NULL, 0) != 0) {
		if (errno != ENOENT)
			err(1, "failed to retrieve system integrity configuration");
		cfg = CSR_DISABLE_VALUE;
	}
	cfg &= 0xfffff1ff;
	printf("System Integrity Protection status: ");
	switch (cfg) {
	case 0:
		puts("enabled.");
		return;
	case CSR_ALLOW_APPLE_INTERNAL:
		puts("enabled (Apple Internal).");
		return;
	case CSR_DISABLE_VALUE:
		puts("disabled.");
		return;
	case CSR_DISABLE_VALUE | CSR_ALLOW_APPLE_INTERNAL:
		puts("disabled (Apple Internal).");
		return;
	}
#define	ON(set)	((set) ? "enabled" : "disabled")
	puts("unknown (Custom Configuration).\n");
	puts("Configuration:");
	printf("\tApple Internal: %s\n", ON(cfg & CSR_ALLOW_APPLE_INTERNAL));
	printf("\tKext Signing: %s\n", ON(!(cfg & CSR_ALLOW_UNTRUSTED_KEXTS)));
	printf("\tFilesystem Protections: %s\n", ON(!(cfg & CSR_ALLOW_UNRESTRICTED_FS)));
	printf("\tDebugging Restrictions: %s\n", ON(!(cfg & CSR_ALLOW_TASK_FOR_PID)));
	printf("\tDTrace Restrictions: %s\n", ON(!(cfg & CSR_ALLOW_UNRESTRICTED_DTRACE)));
	printf("\tNVRAM Protections: %s\n", ON(!(cfg & CSR_ALLOW_UNRESTRICTED_NVRAM)));
	printf("\tBaseSystem Verification: %s\n", ON(!(cfg & CSR_ALLOW_ANY_RECOVERY_OS)));
	puts("\nThis is an unsupported configuration, likely to break in the future and leave your machine in an unknown state.");
}

/* the recovery system sets pearos.recovery in its own loader.conf */
static int
in_recovery(void)
{
	char v[8];

	return (kenv(KENV_GET, "pearos.recovery", v, sizeof(v)) > 0 && strcmp(v, "1") == 0);
}

/*
 * Put the marks of rootless.conf on the volume: the policy is not loaded in the recovery system, so
 * the marks can be written.  The tool of the volume is used, else the one of the running system.
 */
static void
put_marks(const char *volume)
{
	char tool[PATH_MAX], conf[PATH_MAX];
	pid_t pid;
	int st;

	snprintf(tool, sizeof(tool), "%s%s", volume, MKROOTLESS);
	if (access(tool, X_OK) != 0)
		strlcpy(tool, MKROOTLESS, sizeof(tool));
	snprintf(conf, sizeof(conf), "%s%s", volume, ROOTLESS_CONF);
	if ((pid = fork()) == 0) {
		execl(tool, "mkrootless", "-r", volume, conf, (char *)NULL);
		_exit(127);
	}
	if (pid < 0 || waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		errx(1, "failed to protect the system files (%s)", tool);
}

/* config < 0: remove the setting.  volume: where the system to configure is mounted */
static void
configure(const char *volume, int config)
{
	char path[PATH_MAX], dir[PATH_MAX];
	FILE *f;

	if (!in_recovery())
		errx(1, "This tool needs to be executed from Recovery OS.");
	snprintf(dir, sizeof(dir), "%s/boot/loader.conf.d", volume);
	snprintf(path, sizeof(path), "%s%s", volume, CONF);
	if (config < 0) {
		if (unlink(path) != 0 && errno != ENOENT)
			err(1, "failed to clear system integrity configuration");
		puts("Successfully cleared system integrity configuration.\n"
		    "Restart the machine for the changes to take effect.");
		return;
	}
	if (config == 0)
		put_marks(volume);		/* first: a failure leaves the old setting */
	if (mkdir(dir, 0755) != 0 && errno != EEXIST)
		err(1, "failed to update system integrity configuration: %s", dir);
	if ((f = fopen(path, "w")) == NULL ||
	    fprintf(f, "# written by csrutil\nmac_rootless_load=\"YES\"\ncsr-active-config=\"%#x\"\n",
	    config) < 0 || fclose(f) != 0)
		err(1, "failed to update system integrity configuration: %s", path);
	printf("Successfully %s System Integrity Protection.\n"
	    "Restart the machine for the changes to take effect.\n", config == 0 ? "enabled" : "disabled");
}

int
main(int argc, char **argv)
{
	const char *volume = argc > 2 ? argv[2] : "";

	if (argc >= 2 && strcmp(argv[1], "status") == 0)
		status();
	else if (argc >= 2 && strcmp(argv[1], "disable") == 0)
		configure(volume, CSR_DISABLE_VALUE);
	else if (argc >= 2 && strcmp(argv[1], "enable") == 0)
		configure(volume, 0);
	else if (argc >= 2 && strcmp(argv[1], "clear") == 0)
		configure(volume, -1);
	else {
		fputs(usage_text, stderr);
		return (64);
	}
	return (0);
}
