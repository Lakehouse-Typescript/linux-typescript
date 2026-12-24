# Where the code comes from

Every part of this kernel is written from a public document or from watching how
a real Linux system behaves. The source code of the Linux kernel was not opened.
This table names the document behind each part.

| Part | Written from |
| --- | --- |
| System call numbers and structure layouts for riscv64 | musl libc headers (MIT), man-pages section 2 |
| Processor | RISC-V Unprivileged ISA specification, WebAssembly core specification, IEEE 754 |
| Common file layer, credentials | man-pages: open(2), path_resolution(7), inode(7), xattr(7), credentials(7), capabilities(7), user_namespaces(7) |
