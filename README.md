# Linux TypeScript - Run RISC-V Linux in Node.js and browsers

Boot Alpine or run Python from a container image in Node.js or a browser. You can open a shell from the CLI or embed a RISC-V Linux machine in your app. Its virtual processor translates frequently used instructions to WebAssembly.

Node.js 22.18+ · [`linux-typescript` on npm](https://www.npmjs.com/package/linux-typescript) · [Quick start](#quick-start) · [Install from source](#install-from-source) · [CLI](#command-line) · [Features](https://github.com/Lakehouse-Typescript/linux-typescript/blob/main/FEATURES.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE) · [Notice](NOTICE)

<a id="install"></a>

## Quick start

Run `uname -sm` in Alpine to check the guest operating system and processor architecture.

```sh
npm install linux-typescript
npx linux run alpine uname -sm
```

On the first run, the CLI downloads Alpine from Docker Hub. `uname -sm` prints `Linux riscv64`.

For an interactive shell, use `npx linux run alpine`. To keep your files between sessions, start the shell with `npx linux run --disk my.img alpine`. The CLI stores changes in an ext4 disk image.

## Library

Save this as `example.mjs` and run `node example.mjs`. Both commands share one Alpine machine, so the shell can run the script you write to `/hello.sh`.

```js
import { boot } from 'linux-typescript';

const linux = await boot({ image: 'alpine' });

try {
  const { stdout } = await linux.exec('cat /etc/os-release | head -1');
  console.log(stdout); // NAME="Alpine Linux"

  await linux.files.write('/hello.sh', 'echo hello from $(uname -m)');
  console.log((await linux.exec(['sh', '/hello.sh'])).stdout); // hello from riscv64
} finally {
  await linux.shutdown();
}
```

## Browser

Run `npx linux web alpine` to open a browser terminal. For a static site, use `npx linux web --output site alpine`. The [browser guide](docs/browser.md) covers disk images, bundlers and web workers.

## Command line

Run `npx linux --help` to see available options. Run `npx linux --version` to check the installed version.

Once Alpine is available, try `npx linux run alpine /bin/echo hello`. Use `npx linux help run` to inspect the options for starting a program.

[CLI](docs/cli.md) · [Library API](docs/library.md) · [Boot a full system](docs/systems.md) · [Architecture](docs/architecture.md) · [Provenance](docs/provenance.md) · [Development](docs/development.md) · [Memory mappings](docs/development.md#exercise-memory-mappings)

## Install from source

### Run the local CLI

After `npm install` and `npm run build` in the repository root, use these commands to see the options and version for `linux`.

```sh
npm run --silent cli -- --help
npm run --silent cli -- --version
```

### Test the npm archive

Pack the checkout and install the archive in a temporary project. The final command prints the version of `linux` from that project.

```sh
npm install
app=$(mktemp -d)
npm pack --silent --pack-destination "$app"
npm --prefix "$app" install "$app"/*.tgz
"$app/node_modules/.bin/linux" --version
```
