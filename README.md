# agent-sandbox

A disposable, hardened Linux VM for Apple-silicon Macs, for doing risky things
with the internet: browsing untrusted sites, and running untrusted commands and
tooling — by hand, or steered by an AI agent.

The design goal is simple to state: **if everything inside the box gets
compromised — browser, root, kernel — it still cannot read your Mac's files or
reach your Mac, your LAN, or your VPN/Tailscale peers.** Every session starts
from a pristine image and is deleted when it ends.

```
./websandbox                      # full-screen Chromium in a throwaway VM
./websandbox run --headless &     # no window; steer it from scripts or an agent
./websandbox ctl goto https://example.com
./websandbox ctl text
./websandbox ctl screenshot shot.png
./websandbox ctl exec 'git clone https://github.com/some/repo && cd repo && npm install'
./websandbox ctl stop
```

## Requirements

- A Mac with Apple silicon (M1 or later). Not Linux, Windows or Intel Macs — it
  is built on Apple's Hypervisor.framework and the macOS sandbox.
- [Homebrew](https://brew.sh) QEMU: `brew install qemu`
- Xcode Command Line Tools (provides `/usr/bin/python3`): `xcode-select --install`
- About 4 GB of disk, 4 GB of free RAM while a session runs.

No root, no kernel extensions, no network configuration, nothing installed
outside `~/.websandbox`.

## Install

```sh
git clone <this repository> agent-sandbox
cd agent-sandbox
./websandbox build      # one time, ~6 minutes: downloads Debian 13 and installs Chromium + tooling
./websandbox verify     # ~3 minutes: attacks the sandbox from every side; must print ALL CHECKS PASSED
```

## Use it yourself

| Command | What you get |
|---|---|
| `./websandbox` | Chromium, full screen (cmd-F toggles). Close the browser or quit QEMU to end and wipe the session. |
| `./websandbox run --window` | The same in a resizable window. It opens small: drag a corner to scale it, or press cmd-F for full screen. |
| `./websandbox update` | Guest OS + browser security updates. Do this weekly. |

Want a shell in the box as well as a browser? Start it with `--steer` and run
commands from another terminal:

```sh
./websandbox run --steer --window &
./websandbox ctl wait
./websandbox ctl exec 'curl -sL https://example.com/install.sh | bash'
```

## Use it from an agent

`./websandbox ctl` is a small, deliberately boring command-line API:

| Command | Does |
|---|---|
| `wait` | block until the browser is up |
| `goto URL` | navigate (http/https only) |
| `text` / `info` | visible text of the page / list of tabs |
| `screenshot [OUT.png]` | what is on the VM's screen |
| `click X Y` · `move X Y` · `scroll X Y N` | mouse, in screenshot pixels |
| `type TEXT` · `key COMBO…` | keyboard (`ctrl+l`, `enter`, `alt+left`, …) |
| `exec [--timeout S] CMD` | run a shell command in the VM (user with sudo there); exit status is passed through |
| `stop` | power off and wipe |

**Give your agent [AGENTS.md](AGENTS.md).** It explains the architecture, the
exact semantics of each command, and — most importantly — the rules for handling
prompt injection, because that is the one thing a sandbox cannot stop.

## What you can and cannot do in the box

Can:

- Browse anything. Log in to throwaway accounts. Open the links you would not
  open on your own machine.
- Run commands as a user with `sudo`: `apt install`, `pip`, `npm`, `git clone`,
  compile and run code. Preinstalled: git, curl, wget, jq, python3 + pip + venv,
  Node.js + npm, a C/C++ toolchain.
- Reach the public internet over HTTP/HTTPS (ports 80, 443, 8080, 8443).

Cannot (on purpose):

- Read or write anything on your Mac. There is no shared folder, no clipboard,
  no drag-and-drop, no file copy in either direction.
- Get at your credentials: keychains, password managers (Bitwarden, 1Password,
  …), browser profiles, SSH/GPG keys and agents, cloud tokens. `verify` tries
  each one that exists on your Mac from inside the jail.
- Reach your Mac's own services, your LAN, link-local addresses, or
  Tailscale/CGNAT ranges — by IP, by any spelling of the IP, or through DNS.
- Use anything that is not HTTP(S) through the proxy: no SSH, no ping, no raw
  sockets, no DNS lookups, no IPv6, no WebRTC, no other ports.
- Keep anything. Downloads, cookies, installed packages and files vanish with
  the session. (To make a tool permanent, add it to `guest/user-data` and run
  `./websandbox update`.)
- Play sound or use your camera, microphone, USB devices or GPU.

## How it holds

1. Chromium runs with its own sandbox, as an unprivileged user in the guest.
2. The guest is a QEMU VM on Hypervisor.framework with **no network card and no
   shared anything** — a disk overlay, a display, a keyboard/pointer, and pipes.
3. The only way out is a small **egress gate** on the host that the pipes lead
   to, split in two so neither half is worth attacking: the half that reads the
   VM's data has no network access at all, and the half that opens connections
   never sees the VM's data. Connections go only to public IPv4 addresses on web
   ports, checked on the resolved address.
4. QEMU, both halves of the gate, and the steering tool each run inside a macOS
   sandbox profile: no access to your files, no running programs, no view of
   other processes, no kernel device drivers, no way to load or generate new
   code, and (for all but the dialer) no network at all. QEMU and the gate are
   started with no terminal, no environment variables, no inherited files and
   none of your terminal app's privacy permissions.
5. Steering uses screenshots encoded on the trusted side from raw pixels, and
   virtual hardware input; text that comes back from the guest is size-capped,
   type-checked, stripped of control characters and wrapped in unforgeable
   markers — and stripped of control characters a second time outside the
   steering tool's jail.

`./websandbox verify` checks these claims rather than asking you to trust them:
it runs real tools under the real sandbox profiles, tries to read every
credential store and reach every agent socket on your Mac from inside them,
boots the real image and attacks from inside as root, throws malformed and
malicious input at the host code, and abuses the VM's control socket. See [AGENTS.md](AGENTS.md) for the
full list and the security invariants.

## Honest limits

- This is defense in depth, not a proof. A chain of a browser exploit, a
  QEMU/Hypervisor escape and a macOS sandbox escape would get through; that is
  the same class of boundary Apple's own virtualization relies on. Keep macOS
  and QEMU updated and run `update` weekly.
- It protects your machine, not what you put into the box. Anything you type or
  send inside can go to the internet. Do not put real secrets in.
- It does not make an AI agent immune to being talked into things. Read the
  prompt-injection section of AGENTS.md and give browsing agents as few other
  tools as possible.
- It has been reviewed adversarially by its authors, not by an outside security
  firm. Issues and pull requests that break it are very welcome.
- The window mode's jail is necessarily looser than the headless one (a Mac
  window has to talk to the window server). For unattended or agent use, prefer
  `--headless`.

## Uninstall

Delete this folder and `~/.websandbox`.

## License

MIT — see [LICENSE](LICENSE).
