# The command `linux`

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md)

```
linux run [OPTIONS] IMAGE [COMMAND...]
linux web [OPTIONS] [IMAGE [COMMAND...]]
linux pull IMAGE...
linux images
linux rm IMAGE...
linux export [-o FILE] IMAGE
```

`linux help COMMAND` lists all options.

## Images

An IMAGE is one of these:

* the name of a container image: `alpine`, `python:3-slim`, `ghcr.io/owner/name:tag`. The riscv64 variant is used. It is downloaded once; `linux pull` gets a newer one. Credentials that `docker login` stored in its config file are used for private images.
* a tar archive: a root filesystem, or what `docker save` writes
* an ext4 disk image, either partitioned or raw

Images are kept in `~/.cache/linux-ts`, or where `LINUX_TS_CACHE` points to.

## Run

By default, the image chooses the command. In a terminal the program gets a terminal, in a pipe it gets pipes, and its exit code becomes the one of `linux-ts`:

```bash
linux run alpine sort < names.txt > sorted.txt
```

Options that are known from `docker run` do the same here: `-p`, `-v`, `-e`, `--env-file`, `-w`, `-u`, `-m`, `--entrypoint`, `--hostname`. Some that are special:

`--disk FILE` keeps all changes in an ext4 disk image. The first run makes it from IMAGE, later ones start from it:

```bash
linux run --disk work.img debian
```

```bash
linux run --disk work.img
```

`--init` makes the program process 1 on the console of the machine. Images whose command is an init system like `/sbin/init` start this way on their own. Ctrl-C from outside and Ctrl-] tell it to switch the machine off. With `--disk`, `reboot` starts the machine again. [Ubuntu with systemd and Docker](systems.md)

`--host-access` lets programs reach services of this computer, under the address 10.0.2.2, the name `host.internal`, or its own addresses.

Pressing Ctrl-] three times ends the machine from any terminal program.

## The network of a machine

A machine has the address 10.0.2.15 and reaches the internet through the network of your computer. Ports are opened with `-p`, on 127.0.0.1 unless another address is given:

```bash
linux run -p 0.0.0.0:8080:80 -p 5353:53/udp IMAGE
```

## Web

`linux web alpine` prints an address with a secret in it, opens it in your browser and serves it until Ctrl-C. The machine runs inside the page. `--disk NAME` keeps its disk in the storage of the browser, and `-p` opens ports on this computer just like `run`.

`linux web --output DIRECTORY alpine` writes a site for any static web server, with the image in it.

## Export

`linux export alpine > alpine.tar` writes the files of an image or a disk. With a name that ends in `.disk` it writes a compact disk image, which web pages can start from.

Use `linux export -o backup.tar work.img` to replace a regular file once the export finishes. Choose a separate file for the output. The command recognizes symbolic links and hard links to its input. Standard output and pipes receive the archive as it is written.
