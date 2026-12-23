# Lab VM scripts (libxpc of pearOS-bsd/libxpc on darwinator)

Scripts used on the shared FreeBSD lab VM (`ssh -p 2222`), by one agent, in its own directory `/root/xpc-g` (they say so in their paths: change `R=` and the paths at the top).
Rules they keep: an own launchd tree with its own sockets and job copies, children killed by pid (never by pattern), no sysctl changed for longer than a run.

| script | what |
|---|---|
| `reload.sh KO [EXTRA]` | reloads the module only when `kldunload` succeeds (no Darwin process of another user holds it), restores the sysctls of `/root/xpc-g/sysctl.before`; loops until a quiet moment |
| `chain.sh apple\|ours [SECS]` | d's launchd with notifyd, cfprefsd (daemon, agent) and opendirectoryd and a client job that runs `foundation_test` (NSUserDefaults, CFPreferences, NSXPCConnection); `ours` = `DYLD_LIBRARY_PATH` of our libxpc for launchd and so for its children, `PEAR_XPC_STUBLOG` counts stubs |
| `xpc-tests.sh` | `xpc_test`, `names_test`, `foundation_test` with Apple's libxpc and with ours (`DYLD_LIBRARY_PATH`), diffs |
| `stack.sh apple\|ours [SECS]` | the stack of d (all jobs of `/usr/libexec/pearos/jobs` except secd, securityd, trustd; notifyd, wsbridge, the stubs) with an own WindowServer (`-t -s /tmp/g-ws.sock`), ControlCenter, Dock and Finder as jobs of that launchd, then `wsshot`; needs the wsbridge of d at its current state (`SCM_RIGHTS` in Darwin's layout: the older one in `/root/cur/dout` makes every SkyLight client abort in `CGSEventSourceShmemCreateFromMemoryEntry`) |
| `old-build-check.sh` | loads an earlier module build once and runs a plain program (the check of the `0xbad4007` report) |
