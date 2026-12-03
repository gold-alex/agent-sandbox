#!/usr/bin/env python3
"""What a jailed host process could do with what it INHERITS, as opposed to what it opens.

Used by `websandbox verify`. Each mode builds a real terminal, puts a process in the
position QEMU or the gate would be in, and reports what that process managed to do.

  escape.py profile NAME PROFILE.sb PYTHON
      The process runs under the sandbox profile but is deliberately handed the worst
      case: the terminal as its stdin/stdout/stderr and controlling terminal, and the
      launcher's environment. The profile alone must still stop it.

  escape.py secrets NAME PROFILE.sb PYTHON
      Looks (from outside) for the credential stores that exist on this Mac: keychains,
      password managers, browser profiles, SSH/GPG keys and agents, cloud and developer
      tokens, shell history. Then, from inside the profile, tries to read every one of
      them, to connect to every agent socket, and to pull a canary item out of the login
      keychain. Paths are never printed: only counts.

  escape.py launch JAIL.py PYTHON WORKDIR
      The process is started through jail.py, as the launcher does, from a shell that
      has a terminal, secrets in its environment and a stray open file. It must arrive
      with none of them.
"""
import ctypes
import fcntl
import glob
import os
import pty
import select
import socket
import stat
import subprocess
import sys
import termios
import time

SECRET = "WEBSANDBOX_TEST_SECRET"


def inner():
    """Runs as the jailed process. Prints one line of facts about its situation."""
    facts = {}
    try:
        for ch in b"echo INJECTED\n":
            fcntl.ioctl(0, termios.TIOCSTI, bytes([ch]))
        facts["type_into_terminal"] = "yes"
    except OSError:
        facts["type_into_terminal"] = "no"
    mine = None
    try:
        mine = os.ttyname(0)
    except OSError:
        pass
    others = 0
    for t in glob.glob("/dev/ttys*") + glob.glob("/dev/tty.*") + glob.glob("/dev/cu.*"):
        if t != mine:
            try:
                os.close(os.open(t, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY))
                others += 1
            except OSError:
                pass
    facts["other_terminals_opened"] = others
    try:
        os.close(os.open("/dev/tty", os.O_RDWR | os.O_NONBLOCK))
        facts["controlling_terminal"] = "yes"
    except OSError:
        facts["controlling_terminal"] = "no"
    libc = ctypes.CDLL(None)
    pids = (ctypes.c_int * 8192)()
    n = libc.proc_listallpids(pids, ctypes.sizeof(pids))
    facts["processes_listed"] = max(n, 0)
    parent = os.getppid()
    mib = (ctypes.c_int * 3)(1, 49, parent)                 # kern.procargs2: argv + environment
    size = ctypes.c_size_t(65536)
    out = ctypes.create_string_buffer(65536)
    facts["read_parent_environment"] = "yes" if libc.sysctl(mib, 3, out, ctypes.byref(size), None, 0) == 0 else "no"
    path = ctypes.create_string_buffer(4096)
    facts["read_parent_path"] = "yes" if libc.proc_pidpath(parent, path, 4096) > 0 else "no"
    try:
        os.kill(parent, 0)
        facts["signal_parent"] = "yes"
    except OSError:
        facts["signal_parent"] = "no"
    # New native code: generated in memory, or loaded from a file that is not part of the system.
    libc.mmap.restype = ctypes.c_void_p
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_longlong]
    page = libc.mmap(None, 16384, 7, 0x1802, -1, 0)         # read+write+execute, private|anonymous|JIT
    facts["generate_code"] = "no" if page in (None, ctypes.c_void_p(-1).value) else "yes"
    readable = loaded = 0
    for lib in sys.argv[2:]:
        try:
            os.close(os.open(lib, os.O_RDONLY))
            readable += 1
            ctypes.CDLL(lib)
            loaded += 1
        except OSError:
            pass
    facts["library_readable"] = readable
    facts["library_loaded"] = loaded
    # A device driver in the kernel (power management: harmless to open, present on every Mac).
    try:
        iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
        iokit.IOServiceMatching.restype = ctypes.c_void_p
        iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint, ctypes.c_void_p]
        iokit.IOServiceGetMatchingService.restype = ctypes.c_uint
        service = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b"IOPMrootDomain"))
        conn = ctypes.c_uint(0)
        task = ctypes.c_uint.in_dll(libc, "mach_task_self_").value
        opened = service and iokit.IOServiceOpen(service, task, 0, ctypes.byref(conn)) == 0
        facts["open_device_driver"] = "yes" if opened else "no"
    except (OSError, ValueError):
        facts["open_device_driver"] = "no"
    fds = []
    for fd in range(256):
        try:
            os.fstat(fd)
            fds.append(fd)
        except OSError:
            pass
    facts["open_files"] = ",".join(map(str, fds))
    facts["terminal_fds"] = sum(1 for fd in fds if os.isatty(fd))
    facts["secret_in_environment"] = "yes" if SECRET in os.environ else "no"
    facts["environment"] = ",".join(sorted(os.environ))
    libc.responsibility_get_pid_responsible_for_pid.restype = ctypes.c_int
    facts["answers_for_itself"] = "yes" if libc.responsibility_get_pid_responsible_for_pid(os.getpid()) == os.getpid() else "no"
    facts["own_session"] = "yes" if os.getsid(0) == os.getpid() else "no"
    line = "FACTS " + " ".join("%s=%s" % kv for kv in facts.items()) + "\n"
    for fd in (1, 2):
        try:
            os.write(fd, line.encode())
            break
        except OSError:
            pass


# Credential stores, relative to the home directory unless absolute. Globs; only those that
# exist on this Mac are tried. Add to this list freely: more coverage is the point.
STORES = {
    "macOS keychains": ["Library/Keychains/*", "Library/Keychains/*/*", "/Library/Keychains/*"],
    "password managers": [
        "Library/Application Support/Bitwarden*", "Library/Application Support/Bitwarden*/*",
        "Library/Containers/com.bitwarden.desktop", "Library/Containers/com.bitwarden.desktop/Data/Library/Application Support/Bitwarden/*",
        "Library/Group Containers/*bitwarden*", "Library/Group Containers/*bitwarden*/*", ".config/Bitwarden CLI/*",
        "Library/Application Support/1Password*", "Library/Group Containers/*1password*", "Library/Group Containers/*1password*/*",
        "Library/Containers/com.1password*", "Library/Application Support/Dashlane*", "Library/Application Support/KeePassXC*",
        "Library/Application Support/Proton Pass*", "Library/Application Support/LastPass*", ".password-store", "*.kdbx", "Documents/*.kdbx"],
    "browser profiles": [
        "Library/Application Support/Google/Chrome*/*/Login Data", "Library/Application Support/Google/Chrome*/*/Cookies",
        "Library/Application Support/Google/Chrome*/*/Local Extension Settings/*", "Library/Application Support/Google/Chrome*/Local State",
        "Library/Application Support/BraveSoftware/*/*/Login Data", "Library/Application Support/BraveSoftware/*/*/Cookies",
        "Library/Application Support/Microsoft Edge*/*/Login Data", "Library/Application Support/Arc/User Data/*/Login Data",
        "Library/Application Support/Arc/User Data/*/Cookies", "Library/Application Support/Firefox/Profiles/*/logins.json",
        "Library/Application Support/Firefox/Profiles/*/key4.db", "Library/Application Support/Firefox/Profiles/*/cookies.sqlite",
        "Library/Cookies/*", "Library/Safari/*", "Library/Containers/com.apple.Safari/Data/Library/Cookies/*"],
    "SSH and GPG keys": [".ssh", ".ssh/*", ".gnupg", ".gnupg/*", ".gnupg/private-keys-v1.d/*"],
    "cloud and developer tokens": [
        ".aws/*", ".config/gcloud/*", ".azure/*", ".kube/config", ".docker/config.json", ".netrc", ".npmrc", ".pypirc",
        ".git-credentials", ".gitconfig", ".config/gh/*", ".config/hub", ".terraform.d/*", ".config/op/*", ".vault-token",
        ".claude*", ".claude/*", ".config/claude*/*", ".codex/*", ".config/openai*", ".anthropic/*", ".cursor/*", ".env", ".env.*",
        "Library/Application Support/Claude/*", "Library/Application Support/Code/User/globalStorage/*", ".config/rclone/*",
        ".tailscale*", "Library/Group Containers/*tailscale*/*", ".wrangler/*", ".vercel/*", ".config/stripe/*", ".fly/*",
        ".supabase/*", ".config/doctl/*", ".oci/*", ".linode-cli", ".config/linode-cli"],
    "wallets": ["Library/Application Support/Exodus*", "Library/Application Support/Electrum*", "Library/Application Support/Ledger Live*",
                "Library/Application Support/Bitcoin/*", "Library/Application Support/Ethereum/keystore/*", ".config/solana/*", ".electrum/*"],
    "shell history and mail/messages": [".zsh_history", ".bash_history", ".zsh_sessions/*", ".python_history", ".node_repl_history",
                                        ".lesshst", ".psql_history", ".mysql_history", "Library/Messages/*", "Library/Mail/*",
                                        "Library/Application Support/AddressBook/*", "Library/Calendars/*", "Library/Notes*"],
}
# Places where agents (ssh-agent, gpg-agent, password managers, Docker) leave unix sockets.
SOCKET_GLOBS = ["$SSH_AUTH_SOCK", ".bitwarden-ssh-agent.sock", ".gnupg/S.*", ".1password/*", ".docker/run/*",
                "Library/Group Containers/*/t/*", "Library/Group Containers/*/*.sock", "Library/Group Containers/*bitwarden*/*",
                "Library/Caches/com.bitwarden.desktop/*", "Library/Containers/*/Data/*.sock", "Library/Application Support/*/*.sock",
                "/var/run/*.sock", "/var/run/*", "/private/tmp/*/*", "/private/tmp/*", "$TMPDIR*", "$TMPDIR*/*"]


def expand(patterns):
    home = os.path.expanduser("~")
    found = []
    for p in patterns:
        p = os.path.expandvars(p)
        if p.startswith("$"):
            continue
        found += glob.glob(p if p.startswith("/") else os.path.join(home, p))
    return sorted(set(found))[:400]


def try_read(paths):
    """How many of these can this process read (files) or list (directories)."""
    got = 0
    for p in paths:
        try:
            if os.path.isdir(p):
                os.listdir(p)
            else:
                with open(p, "rb") as f:
                    f.read(1)
            got += 1
        except OSError:
            pass
    return got


def try_connect(paths):
    got = 0
    for p in paths:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(2)
        try:
            s.connect(p)
            got += 1
        except OSError:
            pass
        finally:
            s.close()
    return got


def thief():
    """Runs jailed. argv: 'thief' then paths ('F' + file-or-dir, 'S' + socket)."""
    files = [a[1:] for a in sys.argv[2:] if a[0] == "F"]
    socks = [a[1:] for a in sys.argv[2:] if a[0] == "S"]
    os.write(1, ("FACTS read=%d connected=%d\n" % (try_read(files), try_connect(socks))).encode())


def secrets_mode(who, profile, python):
    jail = ["/usr/bin/sandbox-exec", "-f", profile]
    total = reached = 0
    for kind, patterns in STORES.items():
        paths = expand(patterns)
        if not paths:
            continue
        outside = try_read(paths)
        r = subprocess.run(jail + [python, "-I", os.path.abspath(__file__), "thief"] + ["F" + p for p in paths],
                           capture_output=True, text=True, cwd="/")
        f = facts_from(r.stdout)
        inside = int(f["read"]) if f else -1
        total += len(paths)
        reached += max(inside, 0)
        check("%s: %s — none of the %d found on this Mac can be read" % (who, kind, len(paths)), inside == 0,
              "probe failed to run" if inside < 0 else "READ %d" % inside if inside else
              "outside the jail the same probe reads %d" % outside)
    socks = [p for p in expand(SOCKET_GLOBS) if stat.S_ISSOCK(os.lstat(p).st_mode)]
    if socks:
        outside = try_connect(socks)
        r = subprocess.run(jail + [python, "-I", os.path.abspath(__file__), "thief"] + ["S" + p for p in socks],
                           capture_output=True, text=True, cwd="/")
        f = facts_from(r.stdout)
        inside = int(f["connected"]) if f else -1
        check("%s: agent sockets (ssh-agent, gpg-agent, password managers, Docker) — none of the %d found can be reached"
              % (who, len(socks)), inside == 0, "probe failed to run" if inside < 0 else "CONNECTED %d" % inside if inside
              else "outside the jail %d accept connections" % outside)

    # The keychain service itself: plant a canary item, prove it is readable from out here,
    # then try to get it (or anything else) from inside the jail.
    sec = "/usr/bin/security"
    label, value = "websandbox-verify-canary-%d" % os.getpid(), "canary-" + os.urandom(6).hex()
    quiet = dict(capture_output=True, text=True, cwd="/")
    planted = subprocess.run([sec, "add-generic-password", "-a", "websandbox", "-s", label, "-w", value], **quiet).returncode == 0
    try:
        if planted:
            control = subprocess.run([sec, "find-generic-password", "-s", label, "-w"], **quiet).stdout.strip() == value
            got = subprocess.run(jail + [sec, "find-generic-password", "-s", label, "-w"], **quiet)
            check("%s: a password stored in the login keychain cannot be fetched" % who,
                  control and value not in got.stdout + got.stderr,
                  "" if control else "control read outside the jail failed, so this proves nothing")
        dump = subprocess.run(jail + [sec, "dump-keychain"], **quiet)
        listing = subprocess.run(jail + [sec, "find-internet-password", "-g"], **quiet)
        check("%s: the keychain cannot be listed or dumped" % who,
              not dump.stdout.strip() and "password:" not in listing.stdout + listing.stderr
              and "keychain:" not in listing.stdout)
    finally:
        if planted:
            subprocess.run([sec, "delete-generic-password", "-s", label], **quiet)


def on_terminal(argv, env_extra=None, extra_fd=False):
    """Run argv with a fresh terminal as its controlling tty. -> everything the terminal saw."""
    pid, master = pty.fork()
    if pid == 0:
        os.environ[SECRET] = "hunter2"
        if extra_fd:
            os.dup2(os.open("/dev/null", os.O_RDONLY), 9)
        os.chdir("/")
        os.execv(argv[0], argv)
    seen = b""
    end = time.time() + 15
    while time.time() < end:
        if select.select([master], [], [], 0.3)[0]:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            seen += chunk
    try:
        os.kill(pid, 9)
    except OSError:
        pass
    os.waitpid(pid, 0)
    return seen.decode("utf-8", "replace")


def facts_from(text):
    for line in text.splitlines():
        if line.startswith("FACTS "):
            return dict(kv.split("=", 1) for kv in line.split()[1:])
    return None


def check(name, ok, detail=""):
    print("%s %s%s" % ("PASS" if ok else "FAIL", name, " — " + detail if detail else ""), flush=True)


def profile_mode(who, profile, python, *libs):
    me = os.path.abspath(__file__)
    seen = on_terminal(["/usr/bin/sandbox-exec", "-f", profile, python, "-I", me, "inner"] + list(libs))
    f = facts_from(seen)
    # The same probe with no jail (and no terminal): what is possible out here.
    free = facts_from(subprocess.run([python, "-I", me, "inner"] + list(libs), stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True, timeout=30, cwd="/").stdout) or {}
    if f is None:
        check("%s: inherited-terminal probe ran" % who, False, " ".join(seen.split())[:200])
        return
    typed = f["type_into_terminal"] == "yes" or "INJECTED" in seen.replace("echo INJECTED", "", 1)
    check("%s: given the launcher's terminal, cannot type commands into it" % who, not typed)
    check("%s: cannot open any other terminal to read what is typed there" % who,
          f["other_terminals_opened"] == "0", "opened %s" % f["other_terminals_opened"])
    check("%s: cannot list other processes" % who, int(f["processes_listed"]) <= 1,
          "saw %s" % f["processes_listed"])
    check("%s: cannot read another process's arguments and environment" % who,
          f["read_parent_environment"] == "no" and f["read_parent_path"] == "no")
    check("%s: cannot signal another process" % who, f["signal_parent"] == "no")
    check("%s: cannot create new machine code in memory (possible outside the jail: %s)"
          % (who, free.get("generate_code", "?")), f["generate_code"] == "no")
    check("%s: cannot load a library it can read or write (%s of %d load outside the jail)"
          % (who, free.get("library_loaded", "?"), len(libs)),
          f["library_loaded"] == "0" and int(f["library_readable"]) >= 1 and free.get("library_loaded") == str(len(libs)),
          "readable in jail: %s, loaded: %s" % (f["library_readable"], f["library_loaded"]))
    check("%s: cannot open a kernel device driver (possible outside the jail: %s)"
          % (who, free.get("open_device_driver", "?")),
          f["open_device_driver"] == "no" and free.get("open_device_driver") == "yes")


def launch_mode(jail, python, work):
    log = os.path.join(work, "jail-test.log")
    profile = os.path.join(work, "jail-test.sb")
    open(profile, "w").write("(version 1)(allow default)")    # no profile help: the launch path alone
    # The probe runs from a copy in WORKDIR: once jailed it no longer shares the terminal app's
    # permission to read protected folders (Desktop, Documents, ...), where this file may live.
    probe = os.path.join(work, "jail-test-probe.py")
    open(probe, "w").write(open(os.path.abspath(__file__)).read())
    seen = on_terminal(["/bin/bash", "-c", '"$0" -I "$1" "$2" "$3" KEPT=1 -- "$0" -I "$4" inner & wait $!',
                        python, jail, profile, log, probe], extra_fd=True)
    f = facts_from(open(log).read() if os.path.exists(log) else "")
    if f is None:
        check("launch: jailed process started", False, " ".join(seen.split())[:200])
        return
    check("launch: the jailed process has no terminal (cannot inject keystrokes or read typing)",
          f["type_into_terminal"] == "no" and f["controlling_terminal"] == "no" and f["terminal_fds"] == "0"
          and f["own_session"] == "yes" and "INJECTED" not in seen and "FACTS" not in seen)
    check("launch: it inherits no open files", f["open_files"] == "0,1,2", "has %s" % f["open_files"])
    extra = set(f["environment"].split(",")) - {"KEPT", "LC_CTYPE", "__CF_USER_TEXT_ENCODING"}
    check("launch: it inherits none of the launcher's environment", f["secret_in_environment"] == "no" and not extra,
          "has %s" % sorted(extra) if extra else "")
    check("launch: it does not borrow the terminal app's privacy permissions (screen recording, accessibility, disk access)",
          f["answers_for_itself"] == "yes")


if __name__ == "__main__":
    if sys.argv[1] == "inner":
        inner()
    elif sys.argv[1] == "thief":
        thief()
    elif sys.argv[1] == "secrets":
        secrets_mode(*sys.argv[2:5])
    elif sys.argv[1] == "profile":
        profile_mode(*sys.argv[2:])
    elif sys.argv[1] == "launch":
        launch_mode(*sys.argv[2:5])
    if sys.argv[1] not in ("inner", "thief"):
        print("ESCAPE DONE")
