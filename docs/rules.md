# Working rules

1. Never open, search for, download or quote the source code of the Linux kernel, or of any GPL kernel or driver.
   Allowed: the man pages, the `Documentation/` files of the kernel, RFCs, the RISC-V and ELF specifications, musl (MIT),
   and what a real Linux system does when you ask it.
2. Do not rebuild a kernel algorithm from memory either. Design it here, from the documented behaviour, in the way that suits
   one thread of TypeScript. If a structure or name would only make sense to someone who knows the C source, pick another.
   Names that user space can see (errno values, flags, `/proc` files) stay exactly as documented.
3. Test suites (LTP and others) are run, never shipped.
4. Add a row to `docs/provenance.md` for every part you write.
5. No runtime dependencies. TypeScript that Node runs directly: no enums, no namespaces, no parameter properties,
   imports end in `.ts`. `npm run typecheck` stays clean.
6. Node and the browser from the start: only files in `src/host/` may touch `node:` modules or browser APIs.
7. Comments say why, not what. Short sentences.
8. Commits: `feat:`, `fix:`, `perf:`, `chore:`, `docs:`, `test:`. Short and plain, no trailers.
