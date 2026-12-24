/*
 * Runs a program whose socket calls are answered by somebody else.
 *
 * Usage: remote EVENTS COMMANDS REPLIES PROGRAM ARGS...
 *
 * The program and its children run under a seccomp filter that hands all calls
 * on sockets to this process (seccomp_unotify(2)), which passes them on through
 * the pipe EVENTS and does what comes back on COMMANDS. A socket of the other
 * side is represented by one end of a real, otherwise unused socket pair. So
 * descriptors can be duplicated, inherited and closed without anybody's help,
 * and the other end notices when the last one is gone.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PIDFD_THREAD
#define PIDFD_THREAD O_EXCL
#endif

/* The order is known to remote.ts. */
static const int calls[] = {
	SYS_socket, SYS_socketpair, SYS_bind, SYS_listen, SYS_accept, SYS_accept4, SYS_connect, SYS_getsockname, SYS_getpeername,
	SYS_sendto, SYS_recvfrom, SYS_setsockopt, SYS_getsockopt, SYS_shutdown, SYS_sendmsg, SYS_recvmsg, SYS_sendmmsg, SYS_recvmmsg,
	SYS_read, SYS_write, SYS_readv, SYS_writev, SYS_ioctl, SYS_fcntl, SYS_ppoll, SYS_pselect6, SYS_openat,
#ifdef SYS_poll
	SYS_poll, SYS_select, SYS_open,
#endif
};
#define CALLS (int)(sizeof calls / sizeof *calls)
enum { FIRST_FILE_CALL = 18, LAST_FILE_CALL = 23, CALL_OPENAT = 26, CALL_OPEN = 29 };

struct event {
	uint32_t kind; /* 1: call, 2: a socket is no longer used, 3: the program ended */
	int32_t call;
	uint64_t id;
	int32_t tid, tgid;
	int64_t inode; /* of the socket behind the first argument, 0: another file, -1: bad descriptor */
	uint64_t args[6];
	char path[104];
};
struct command {
	uint64_t op;
	int64_t a, b, c, d;
};
struct reply {
	int64_t result, extra;
};
enum { RESPOND = 1, CONTINUE, ADD_SOCKET, GET_FILE, ADD_FILE, CLOSE_FILE, POLL, KILL, LOOKUP, VALID };

struct proxy {
	int fd;
	int64_t inode;
} *proxies;
static int proxy_count, epoll, listener, events_fd;

static void die(const char *what)
{
	perror(what);
	exit(99);
}
static void put(int fd, const void *data, size_t n)
{
	if (write(fd, data, n) != (ssize_t)n) die("write");
}

static int64_t inode_at(int tid, int fd)
{
	char path[64];
	struct stat st;
	snprintf(path, sizeof path, "/proc/%d/fd/%d", tid, fd);
	if (stat(path, &st)) return -1;
	if (!S_ISSOCK(st.st_mode)) return 0;
	for (int i = 0; i < proxy_count; i++)
		if (proxies[i].fd >= 0 && proxies[i].inode == (int64_t)st.st_ino) return st.st_ino;
	return 0;
}
static int take(int tid, int fd)
{
	int p = syscall(SYS_pidfd_open, tid, PIDFD_THREAD);
	if (p < 0) return -errno;
	int f = syscall(SYS_pidfd_getfd, p, fd, 0);
	int e = errno;
	close(p);
	return f < 0 ? -e : f;
}
static int group_of(int tid)
{
	char path[64], line[256];
	int tgid = tid;
	snprintf(path, sizeof path, "/proc/%d/status", tid);
	FILE *f = fopen(path, "r");
	if (!f) return tid;
	while (fgets(line, sizeof line, f))
		if (sscanf(line, "Tgid: %d", &tgid) == 1) break;
	fclose(f);
	return tgid;
}

/* Report the sockets that nobody has open any more. */
static void report_closed(void)
{
	struct epoll_event e;
	while (epoll_wait(epoll, &e, 1, 0) == 1) {
		struct proxy *p = &proxies[e.data.u32];
		struct event v = { .kind = 2, .inode = p->inode };
		close(p->fd);
		p->fd = -1;
		put(events_fd, &v, sizeof v);
	}
}

static int respond(uint64_t id, int64_t value, int error, int flags)
{
	struct seccomp_notif_resp r = { .id = id, .val = value, .error = error, .flags = flags };
	return ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &r) ? -errno : 0;
}
static int add(uint64_t id, int fd, int cloexec)
{
	struct seccomp_notif_addfd a = { .id = id, .srcfd = fd, .newfd_flags = cloexec ? O_CLOEXEC : 0 };
	int r = ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD, &a);
	return r < 0 ? -errno : r;
}

static int interesting(const char *path)
{
	static const char *const prefixes[] = { "/proc/net", "/proc/self/net", "/proc/thread-self/net", "/proc/sys/net/", "/sys/class/net/", "/dev/net/tun", 0 };
	for (int i = 0; prefixes[i]; i++)
		if (!strncmp(path, prefixes[i], strlen(prefixes[i]))) return 1;
	int pid, n = 0;
	return sscanf(path, "/proc/%d/net/%n", &pid, &n) == 1 && n > 0;
}

static void on_call(void)
{
	struct seccomp_notif n;
	memset(&n, 0, sizeof n);
	if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &n)) {
		if (errno == ENOENT || errno == EINTR) return;
		die("receive");
	}
	struct event v = { .kind = 1, .call = -1, .id = n.id, .tid = n.pid };
	for (int i = 0; i < CALLS; i++)
		if (calls[i] == n.data.nr) v.call = i;
	if (v.call == CALL_OPENAT || v.call == CALL_OPEN) {
		char mem[64];
		uint64_t at = n.data.args[v.call == CALL_OPENAT];
		snprintf(mem, sizeof mem, "/proc/%d/mem", n.pid);
		int f = open(mem, O_RDONLY | O_CLOEXEC);
		for (size_t i = 0; f >= 0 && i < sizeof v.path - 1; i++)
			if (pread(f, v.path + i, 1, at + i) != 1 || !v.path[i]) break;
		if (f >= 0) close(f);
		if (!interesting(v.path)) {
			respond(n.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
			return;
		}
	} else if (v.call != 0 && v.call != 1) {
		v.inode = inode_at(n.pid, n.data.args[0]);
		if (v.call >= FIRST_FILE_CALL && v.call <= LAST_FILE_CALL && v.inode <= 0) {
			respond(n.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
			return;
		}
	}
	v.tgid = group_of(n.pid);
	memcpy(v.args, n.data.args, sizeof v.args);
	report_closed();
	put(events_fd, &v, sizeof v);
}

static struct reply execute(const struct command *c)
{
	struct reply r = { 0, 0 };
	switch (c->op) {
	case RESPOND: r.result = respond(c->a, c->b, c->c, 0); break;
	case CONTINUE: r.result = respond(c->a, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE); break;
	case ADD_SOCKET: {
		int pair[2];
		struct stat st;
		if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair)) die("socketpair");
		fstat(pair[1], &st);
		r.result = add(c->a, pair[1], c->b);
		r.extra = st.st_ino;
		if (r.result < 0) {
			close(pair[0]);
			close(pair[1]);
			break;
		}
		proxies = realloc(proxies, (proxy_count + 1) * sizeof *proxies);
		proxies[proxy_count] = (struct proxy){ pair[0], st.st_ino };
		struct epoll_event e = { .events = EPOLLRDHUP, .data.u32 = proxy_count++ };
		epoll_ctl(epoll, EPOLL_CTL_ADD, pair[0], &e);
		close(pair[1]);
		break;
	}
	case GET_FILE: r.result = take(c->a, c->b); break;
	case ADD_FILE: r.result = add(c->a, c->b, c->c); break;
	case CLOSE_FILE: close(c->a); break;
	case POLL: {
		int f = take(c->a, c->b);
		struct pollfd p = { .fd = f, .events = c->c };
		if (f < 0) {
			r.result = POLLNVAL;
			break;
		}
		poll(&p, 1, 0);
		r.result = p.revents;
		close(f);
		break;
	}
	case KILL: r.result = kill(c->a, c->b); break;
	case LOOKUP: r.result = inode_at(c->a, c->b); break;
	case VALID: {
		uint64_t id = c->a;
		r.result = ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0;
		break;
	}
	}
	return r;
}

int main(int argc, char **argv)
{
	if (argc < 5) return 98;
	int *shared = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	*shared = -1;
	pid_t child = fork();
	if (child == 0) {
		struct sock_filter f[CALLS + 4];
		int n = 0;
		f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
		for (int i = 0; i < CALLS; i++) f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, calls[i], CALLS - i, 0);
		f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
		f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
		struct sock_fprog p = { n, f };
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
		int fd = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &p);
		*(volatile int *)shared = fd < 0 ? -2 : fd;
		if (fd < 0) _exit(97);
		/* The listener would be closed by exec, so wait until it was taken. */
		while (!((volatile int *)shared)[1]) usleep(100);
		execvp(argv[4], argv + 4);
		_exit(127);
	}
	while (*(volatile int *)shared == -1) usleep(100);
	if (*shared == -2) die("seccomp");
	listener = take(child, *shared);
	if (listener < 0) die("listener");
	((volatile int *)shared)[1] = 1;
	events_fd = open(argv[1], O_WRONLY | O_CLOEXEC);
	int commands = open(argv[2], O_RDONLY | O_CLOEXEC), replies = open(argv[3], O_WRONLY | O_CLOEXEC);
	epoll = epoll_create1(EPOLL_CLOEXEC);
	struct pollfd p[3] = { { listener, POLLIN, 0 }, { commands, POLLIN, 0 }, { epoll, POLLIN, 0 } };
	int status = 0, ended = 0;
	for (;;) {
		if (!ended && waitpid(child, &status, WNOHANG) == child) {
			struct event v = { .kind = 3, .call = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status) };
			report_closed();
			put(events_fd, &v, sizeof v);
			ended = 1;
		}
		poll(p, 3, 20);
		if (p[1].revents & POLLIN) {
			struct command c;
			if (read(commands, &c, sizeof c) != sizeof c) return 0;
			struct reply r = execute(&c);
			put(replies, &r, sizeof r);
			continue;
		}
		if (p[1].revents & POLLHUP) return 0;
		if (p[2].revents & POLLIN) report_closed();
		if (p[0].revents & POLLIN) on_call();
		if (p[0].revents & (POLLHUP | POLLERR)) p[0].fd = -1;
	}
}
