# Whole systems

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md)

A machine can run a complete distribution: systemd with its services and logins, and container engines on top of it.

## Ubuntu with systemd

The first command makes a disk with everything that a container image leaves out:

```bash
linux run --disk ubuntu.img ubuntu:24.04 sh -c 'apt-get update && apt-get install -y --no-install-recommends systemd-sysv udev dbus && echo root:secret | chpasswd'
```

The second one switches it on, and shows its console:

```bash
linux run -m 1g -p 8080:80 --disk ubuntu.img ubuntu:24.04 /sbin/init
```

Log in as `root`. `systemctl`, `journalctl`, `loginctl`, timers, sockets, sandboxed services and `systemd-nspawn` do what they do on any computer. `reboot` starts the machine again, `poweroff` ends the command.

## Docker

In that machine:

```bash
apt-get install -y docker.io && systemctl start docker
```

```bash
docker run -d -p 80:80 nginx:alpine
```

The page is at `http://localhost:8080`, through the port that `linux run` opened. Volumes, networks, limits for memory and processors, `docker exec` and `docker build` are there as well.

<a id="podman-without-root"></a>

## Rootless Podman

```bash
apt-get install -y podman && adduser me
```

Log in as `me`:

```bash
podman run --rm docker.io/library/alpine id
```

The container's root is an ordinary user outside, with user namespaces and an overlay of its own.

## From a program

```ts
import { boot } from 'linux-typescript';

const linux = await boot({ image: 'ubuntu:24.04', disk: 'ubuntu.img', init: ['/sbin/init'], memory: 1024 });
await linux.exec('until [ -S /run/systemd/private ]; do sleep 0.1; done; systemctl is-system-running --wait');

const { stdout } = await linux.exec('systemctl list-units --type=service --state=running');
await linux.shutdown({ timeout: 30000 }); // systemd stops its services first
```

## More that runs on it

* **FUSE**: `sshfs`, `squashfuse`, `bindfs`, `fuse-overlayfs`
* **io_uring**: queues, fixed files and buffers, multishot requests, provided buffers
* **Swap**: files and partitions, with `mkswap` and `swapon`
* **Crash reports**: `core_pattern` with a file or a program, like `systemd-coredump`
* **Servers**: PostgreSQL, MariaDB, Redis, nginx, Apache httpd
* **Languages**: Python, Node.js, Go, Rust, Java, Ruby, PHP
