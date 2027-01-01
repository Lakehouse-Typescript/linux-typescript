# Working rules

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md)

1. Keep Linux kernel source and all GPL kernel and driver source off limits for opening, searching, downloading
   and quoting. Use only the man pages, kernel `Documentation/` files, RFCs, the RISC-V and ELF specifications,
   musl (MIT), and observations from a real Linux system.
2. Design each algorithm from documented behaviour alone. Keep remembered kernel implementations out of the design.
   Optimize for one thread of TypeScript. Choose names and structures that make sense from the public behaviour.
   Names that user space can see (errno values, flags, `/proc` files) stay exactly as documented.
3. Run LTP and other test suites externally. Keep them out of the distribution.
4. Add a row to `docs/provenance.md` for every part you write.
5. Keep the runtime dependency-free. Use erasable TypeScript. Replace enums with literal unions, namespaces with ES modules
   and constructor parameter properties with explicit fields. End imports in `.ts`. `npm run typecheck` stays clean.
6. Node and the browser from the start: only files in `src/host/` may touch `node:` modules or browser APIs.
7. Explain the reason for a decision in short comments.
8. Commits: `feat:`, `fix:`, `perf:`, `chore:`, `docs:`, `test:`. Use a short, plain subject and omit trailers.
