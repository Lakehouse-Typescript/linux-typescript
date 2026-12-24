# Development

Node runs the sources directly:

```bash
npm install
```

```bash
node src/cli.ts run alpine
```

| | |
| --- | --- |
| `npm run typecheck` | the compiler as a linter |
| `npm test` | everything in `test/`. Parts that need Docker Hub, `e2fsck` or Playwright run where these exist |
| `npm run build` | `dist/`, with the page of `linux-ts web` |
| `node tools/boot.ts -t rootfs.tar.gz ls` | a program with a trace of its system calls |
| `node tools/cpu-bench.ts` | speed of the processor |
| `node tools/riscv-tests.ts` | the official instruction tests, from a checkout with binaries |
| `node tools/ltp.ts` | the Linux Test Project, from a build for riscv64 |

[Working rules](rules.md) · [Where the code comes from](provenance.md)
