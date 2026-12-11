# ports

Show every open UDP and TCP port on this machine.

```
  ports  18 open

  UDP  7
  ───────────────────────────────────────────────────────────
   PORT  ADDRESS      FAMILY  SCOPE           OWNER
     53  127.0.0.53   IPv4    localhost       systemd-resolve
   5353  0.0.0.0      IPv4    all interfaces  avahi
   5353  224.0.0.251  IPv4    multicast       chrome

  TCP  11
  ───────────────────────────────────────────────────────────
   PORT  ADDRESS      FAMILY  SCOPE           OWNER
     22  0.0.0.0      IPv4    all interfaces  sshd
  10808  127.0.0.1    IPv4    localhost       root
```

## Install

```sh
GOPROXY=direct go install github.com/ogpourya/ports@latest
```

Or download the Linux binary (amd64 or arm64) from [Releases](https://github.com/ogpourya/ports/releases).

## Use

```sh
ports          # UDP first, then TCP
ports -h       # help
ports -V       # version
```

`SCOPE` is who can reach the address: all interfaces, localhost, link-local, multicast.
`OWNER` is the process, or the user when the kernel hides it. `sudo ports` shows the process.
