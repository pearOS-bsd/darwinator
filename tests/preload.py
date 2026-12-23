#!/usr/bin/env python3
"""The module preloaded by the boot loader (darwinator_load="YES") must run Mach-O files.

tests/run.sh loads the module with kldload, on a system that is already up; a preloaded module's load event
runs in the middle of the boot, where much of the system does not exist yet.  This test runs on a Linux host
with QEMU: it boots a stock FreeBSD image, installs the module, adds darwinator_load="YES", reboots and runs
a Mach-O file.  Everything goes over the serial console.

    python3 tests/preload.py FreeBSD-14.5-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2 darwinator.ko

The image is not changed (snapshot=on).  Exit status 0: passed.
"""
import os
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

PANIC = re.compile(rb"Fatal trap|\npanic:|db> ")


class Serial:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        for _ in range(100):
            try:
                self.sock.connect(path)
                break
            except OSError:
                time.sleep(0.1)
        self.sock.settimeout(0.5)
        self.buf = b""

    def expect(self, pattern, timeout, interrupt=None):
        """Wait for pattern; returns its match and drops the output up to it."""
        end = time.time() + timeout
        last = 0.0
        while time.time() < end:
            try:
                data = self.sock.recv(65536)
                if not data:
                    sys.exit("FAIL: the VM stopped")
                sys.stdout.write(data.decode("utf-8", "replace"))
                sys.stdout.flush()
                self.buf += data
            except socket.timeout:
                pass
            if PANIC.search(self.buf):
                time.sleep(5)
                try:
                    sys.stdout.write(self.sock.recv(65536).decode("utf-8", "replace"))
                except socket.timeout:
                    pass
                sys.exit("\nFAIL: kernel panic")
            m = re.search(pattern, self.buf)
            if m:
                self.buf = self.buf[m.end():]
                return m
            if interrupt and time.time() - last > 30 and re.search(interrupt, self.buf):
                self.send("\x03")
                last = time.time()
                self.buf = b""
        sys.exit("\nFAIL: timeout waiting for %r" % pattern)

    def send(self, text):
        for ch in text:           # the loader and a slow tty drop characters that come all at once
            self.sock.sendall(ch.encode())
            time.sleep(0.005)

    def login(self):
        # a new cloud image updates itself at its first boot, which takes a long time: interrupt that
        self.expect(rb"login: ", 900, interrupt=rb"freebsd-update")
        self.send("root\n")
        self.expect(rb"# ", 60)
        self.send("exec /bin/sh\n")
        self.expect(rb"# ", 60)

    def run(self, command, timeout=120):
        """Run a shell command; returns (exit status, output)."""
        self.send(command + "; echo \"<<$?>>\"\n")
        m = self.expect(rb"(?s)^(.*?)<<(\d+)>>", timeout)
        return int(m.group(2)), m.group(1).decode("utf-8", "replace")


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    image, ko = (os.path.abspath(a) for a in sys.argv[1:])
    top = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    with tempfile.TemporaryDirectory() as tmp:
        macho = os.path.join(tmp, "macho")
        subprocess.run([sys.executable, os.path.join(top, "tools", "mkmacho.py"), "--arch", "x86_64",
                        "--entry", "main", "-o", macho], check=True)
        os.chmod(macho, 0o755)
        disk = os.path.join(tmp, "files.tar")     # the guest reads it as a raw disk
        with tarfile.open(disk, "w", format=tarfile.USTAR_FORMAT) as tar:
            tar.add(ko, "darwinator.ko")
            tar.add(macho, "macho")
        with open(disk, "ab") as f:
            f.truncate((os.path.getsize(disk) + (1 << 20)) // 512 * 512)
        sock = os.path.join(tmp, "serial")
        accel = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else ["-cpu", "max"]
        qemu = subprocess.Popen(["qemu-system-x86_64", *accel, "-smp", "4", "-m", "3G", "-display", "none",
                                 "-drive", "file=%s,if=virtio,snapshot=on" % image,
                                 "-drive", "file=%s,if=virtio,format=raw" % disk,
                                 "-nic", "user,model=virtio-net-pci",
                                 "-serial", "unix:%s,server=on,wait=on" % sock])
        try:
            vm = Serial(sock)
            vm.login()
            st, out = vm.run("mkdir -p /root/t /boot/modules && tar -xf /dev/vtbd1 -C /root/t && "
                             "cp /root/t/darwinator.ko /boot/modules/ && "
                             "echo 'darwinator_load=\"YES\"' >> /boot/loader.conf && sync")
            if st != 0:
                sys.exit("\nFAIL: cannot install the module: " + out)
            vm.send("shutdown -r now\n")
            vm.login()
            st, out = vm.run("kldstat -m darwinator")
            if st != 0:
                sys.exit("\nFAIL: the loader did not load the module")
            for attempt in (1, 2):
                st, out = vm.run("/root/t/macho")
                if st != 7 or "hello from a Mach-O file" not in out:
                    sys.exit("\nFAIL: Mach-O run %d: status %d" % (attempt, st))
            print("\nok   preload: the module loaded by the boot loader runs Mach-O files")
        finally:
            qemu.kill()
            qemu.wait()


if __name__ == "__main__":
    main()
