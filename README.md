# Linux TypeScript — RISC-V Linux in Node.js and browsers

Run Alpine, Python or a full Linux system from a container image. The TypeScript kernel compiles RISC-V instructions to WebAssembly as programs run. Use the CLI for a shell or embed a machine in your application.

Node.js 22.18+ · [`linux-typescript` on npm](https://www.npmjs.com/package/linux-typescript) · [Quick start](#quick-start) · [Features](https://github.com/Lakehouse-Typescript/linux-typescript/blob/main/FEATURES.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE) · [Notice](NOTICE)

<a id="install"></a>

## Quick start

```sh
npm install linux-typescript
npx linux run alpine uname -sm
```

The first run downloads Alpine from Docker Hub and prints `Linux riscv64`. Run `npx linux run alpine` for an interactive shell. Add `--disk my.img` to keep changes in an ext4 image.

## Library

Save this as `example.mjs` and run `node example.mjs`. Both commands share the same machine and filesystem.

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

[CLI](docs/cli.md) · [Library API](docs/library.md) · [Boot a full system](docs/systems.md) · [Architecture](docs/architecture.md) · [Provenance](docs/provenance.md) · [Development](docs/development.md) · [Memory mappings](docs/development.md#exercise-memory-mappings)
