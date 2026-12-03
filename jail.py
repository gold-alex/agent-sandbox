#!/usr/bin/env python3
"""Start a host process that will handle hostile data, with nothing to inherit.

    jail.py PROFILE LOGFILE CWD_ENV... -- PROGRAM ARGS...

A sandbox profile limits what a process can *open*; it does not take away what
the process was handed at birth. So before the profile is applied this:

  * leaves the terminal: new session (no controlling tty, so no keystroke
    injection into the shell that started us), stdin from /dev/null, stdout and
    stderr to LOGFILE, every other file descriptor closed;
  * drops the environment (it may hold tokens) down to the NAME=VALUE pairs given;
  * disclaims "responsibility": macOS otherwise judges privacy permissions
    (screen recording, accessibility, full disk access) by the app that started
    us, i.e. the user's terminal, and would lend them to the jailed process;
  * replaces itself (same pid) with: sandbox-exec -f PROFILE PROGRAM ARGS...

Fails closed: if any step cannot be done, nothing is started.
"""
import ctypes
import os
import sys

POSIX_SPAWN_SETEXEC = 0x0040
POSIX_SPAWN_CLOEXEC_DEFAULT = 0x4000
SANDBOX_EXEC = b"/usr/bin/sandbox-exec"


def main():
    profile, logfile = sys.argv[1], sys.argv[2]
    split = sys.argv.index("--")
    env = [a.encode() for a in sys.argv[3:split]]
    argv = [SANDBOX_EXEC, b"-f", profile.encode()] + [a.encode() for a in sys.argv[split + 1:]]

    os.setsid()                                   # raises if we would keep the terminal
    null = os.open("/dev/null", os.O_RDONLY)
    log = os.open(logfile, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    os.dup2(null, 0)
    os.dup2(log, 1)
    os.dup2(log, 2)
    os.chdir("/")
    os.umask(0o077)

    libc = ctypes.CDLL(None, use_errno=True)
    attr = ctypes.c_void_p()
    acts = ctypes.c_void_p()

    def check(rc, what):
        if rc != 0:
            os.write(2, ("jail: %s failed (%d)\n" % (what, rc)).encode())
            os._exit(111)

    check(libc.posix_spawnattr_init(ctypes.byref(attr)), "spawnattr_init")
    # CLOEXEC_DEFAULT: the new image gets fds 0-2 (named below) and nothing else.
    check(libc.posix_spawnattr_setflags(ctypes.byref(attr), ctypes.c_short(
        POSIX_SPAWN_SETEXEC | POSIX_SPAWN_CLOEXEC_DEFAULT)), "spawnattr_setflags")
    check(libc.responsibility_spawnattrs_setdisclaim(ctypes.byref(attr), 1), "disclaim")
    check(libc.posix_spawn_file_actions_init(ctypes.byref(acts)), "file_actions_init")
    for fd in (0, 1, 2):
        check(libc.posix_spawn_file_actions_addinherit_np(ctypes.byref(acts), fd), "addinherit")

    def cvec(items):
        arr = (ctypes.c_char_p * (len(items) + 1))()
        arr[:len(items)] = items
        return arr

    pid = ctypes.c_int()
    rc = libc.posix_spawn(ctypes.byref(pid), SANDBOX_EXEC, ctypes.byref(acts), ctypes.byref(attr),
                          cvec(argv), cvec(env))
    check(rc or 1, "exec")                        # only reached if the exec did not happen


if __name__ == "__main__":
    main()
