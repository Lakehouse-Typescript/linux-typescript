# Where the code comes from

Every part of this kernel is written from a public document or from watching how
a real Linux system behaves. The source code of the Linux kernel was not opened.
This table names the document behind each part.

| Part | Written from |
| --- | --- |
| System call numbers and structure layouts for riscv64 | musl libc headers (MIT), man-pages section 2 |
| Processor | RISC-V Unprivileged ISA specification, WebAssembly core specification, IEEE 754 |
| Common file layer, credentials | man-pages: open(2), path_resolution(7), inode(7), xattr(7), credentials(7), capabilities(7), user_namespaces(7) |
| Sockets, addresses, socket options | man-pages: socket(2), socket(7), ip(7), ipv6(7), send(2), recv(2), cmsg(3), numbers from musl headers, edge cases from programs run on a real system |
| IPv4, ARP, ICMP, IGMP, fragments | RFC 791, 792, 815, 826, 1122, 1191, 1812, 2236, 5227, 6864, icmp(7), arp(7) |
| IPv6, neighbour discovery, ICMPv6 | RFC 8200, 4291, 4443, 4861, 4862, 6724, 8201 |
| UDP, raw and ping sockets | RFC 768, udp(7), raw(7), icmp(7) |
| TCP | RFC 9293, 5681, 6298, 6582, 7323, 2018, 2883, 6675, 6937, 8985, 9438, 5961, 6528, 3522, tcp(7) |
| Packet sockets, classic BPF | packet(7), McCanne and Jacobson: The BSD Packet Filter (1993) |
| Unix sockets | unix(7), queue lengths and errors observed on a real system |
