/* OWL's sandbox (daemon/sandbox.c), unprivileged: the allow-list in a child process (seccomp
 * needs no root once no-new-privileges is set), allowed calls work, others end the child with
 * SIGSYS in kill mode and go through in log mode; the privilege drop, in a user namespace
 * where the child holds every capability as OWL holds the helper's two. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/capability.h>
#include <linux/filter.h>

#include "sandbox.h"

static int failures;

#define CHECK(cond, ...) \
	do { \
		if (!(cond)) { \
			failures++; \
			fprintf(stderr, "  FAIL %s:%d: %s: ", __FILE__, __LINE__, #cond); \
			fprintf(stderr, __VA_ARGS__); \
			fprintf(stderr, "\n"); \
		} \
	} while (0)

static char scratch[256];

/* Run `body` in a child under the allow-list in `mode`; returns its wait status. The body
 * returns 0 for success and exits through _exit (exit_group, allowed). */
static int under_filter(enum sandbox_seccomp_mode mode, int (*body)(void)) {
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		if (sandbox_seccomp(mode) < 0)
			_exit(90);
		_exit(body());
	}
	int status = 0;
	waitpid(pid, &status, 0);
	if (getenv("SANDBOX_TEST_VERBOSE"))
		fprintf(stderr, "  child: %s %d\n", WIFSIGNALED(status) ? "signal" : "exit",
		        WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
	return status;
}

static int exited_ok(int status) {
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int killed_by_sigsys(int status) {
	return WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS;
}

/* ---- bodies ---- */

static int pipe_fds[2];

static int allowed_calls(void) {
	/* what OWL's loop does: read and write descriptors it holds, poll, time, memory, signals */
	char b = 'x';
	if (write(pipe_fds[1], &b, 1) != 1 || read(pipe_fds[0], &b, 1) != 1)
		return 1;
	if (getpid() <= 0)
		return 2;
	void *m = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (m == MAP_FAILED || mprotect(m, 4096, PROT_READ) < 0 || munmap(m, 1 << 20) < 0)
		return 3;
	char *big = malloc(64 << 20); /* glibc: mmap */
	if (!big)
		return 4;
	big[0] = 1;
	free(big);
	if (syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), 0) < 0) /* itself, signal 0 */
		return 5;
	struct timespec ts;
	if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts) < 0) /* the non-vDSO route */
		return 6;
	signal(SIGUSR1, SIG_IGN);
	raise(SIGUSR1);
	return 0;
}

static int call_execve(void) {
	char *argv[] = {"/bin/true", NULL};
	execve("/bin/true", argv, NULL);
	return 0; /* the call failed without killing: wrong */
}

static int call_open_new_file(void) {
	int fd = open(scratch, O_CREAT | O_WRONLY, 0600);
	return fd >= 0 ? 0 : 0; /* in kill mode never reached; in log mode the file exists */
}

static int call_socket(void) {
	return socket(AF_PACKET, SOCK_RAW, 0) >= 0 ? 0 : 0;
}

static int call_mmap_exec(void) {
	mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	return 0;
}

static int call_mprotect_exec(void) {
	void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (m == MAP_FAILED)
		return 1;
	mprotect(m, 4096, PROT_READ | PROT_EXEC);
	return 0;
}

static int sock_fd = -1;

static int call_ioctl_allowed(void) {
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, "lo");
	return ioctl(sock_fd, SIOCGIFFLAGS, &ifr) < 0 ? 1 : 0;
}

static int call_ioctl_set(void) {
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, "lo");
	ioctl(sock_fd, SIOCSIFFLAGS, &ifr);
	return 0;
}

static int call_kill_parent(void) {
	syscall(SYS_tgkill, getppid(), getppid(), 0);
	return 0;
}

static int call_setsockopt(void) {
	int v = 1 << 20;
	setsockopt(sock_fd, SOL_SOCKET, SO_SNDBUF, &v, sizeof(v));
	return 0;
}

#ifdef __x86_64__
static int call_x32(void) {
	syscall(__NR_getpid | 0x40000000);
	return 0;
}

static int call_i386(void) {
	/* getpid through the 32-bit entry (int 0x80, number 20 there) */
	long ret;
	__asm__ volatile("int $0x80" : "=a"(ret) : "a"(20) : "memory");
	return 0;
}
#endif

/* ---- tests ---- */

static void test_kill_mode(void) {
	CHECK(exited_ok(under_filter(SANDBOX_SECCOMP_KILL, allowed_calls)), "allowed calls work under the filter");
	CHECK(killed_by_sigsys(under_filter(SANDBOX_SECCOMP_KILL, call_execve)), "execve ends the process");
	unlink(scratch);
	CHECK(killed_by_sigsys(under_filter(SANDBOX_SECCOMP_KILL, call_open_new_file)), "open ends the process");
	CHECK(access(scratch, F_OK) < 0, "and the file was not created");
	CHECK(killed_by_sigsys(under_filter(SANDBOX_SECCOMP_KILL, call_socket)), "socket ends the process");
	CHECK(killed_by_sigsys(under_filter(SANDBOX_SECCOMP_KILL, call_mmap_exec)), "executable mmap ends the process");
	CHECK(killed_by_sigsys(under_filter(SANDBOX_SECCOMP_KILL, call_mprotect_exec)),
	      "mprotect to executable ends the process");
	CHECK(exited_ok(under_filter(SANDBOX_SECCOMP_KILL, call_ioctl_allowed)), "SIOCGIFFLAGS is allowed");
	CHECK(killed_by_sigsys(under_filter(SANDBOX_SECCOMP_KILL, call_ioctl_set)), "SIOCSIFFLAGS ends the process");
	CHECK(killed_by_sigsys(under_filter(SANDBOX_SECCOMP_KILL, call_kill_parent)),
	      "signalling another process ends the process");
	CHECK(killed_by_sigsys(under_filter(SANDBOX_SECCOMP_KILL, call_setsockopt)), "setsockopt ends the process");
#ifdef __x86_64__
	CHECK(killed_by_sigsys(under_filter(SANDBOX_SECCOMP_KILL, call_x32)), "an x32 call ends the process");
	CHECK(killed_by_sigsys(under_filter(SANDBOX_SECCOMP_KILL, call_i386)), "an i386 call ends the process");
#endif
}

static void test_log_mode(void) {
	unlink(scratch);
	CHECK(exited_ok(under_filter(SANDBOX_SECCOMP_LOG, allowed_calls)), "allowed calls work");
	CHECK(exited_ok(under_filter(SANDBOX_SECCOMP_LOG, call_open_new_file)), "open goes through in log mode");
	CHECK(access(scratch, F_OK) == 0, "and the file exists");
	unlink(scratch);
	CHECK(exited_ok(under_filter(SANDBOX_SECCOMP_LOG, call_socket)), "socket goes through in log mode");
	CHECK(exited_ok(under_filter(SANDBOX_SECCOMP_LOG, call_mmap_exec)), "executable mmap goes through in log mode");
}

static void test_off_and_parse(void) {
	CHECK(sandbox_parse_seccomp("kill") == SANDBOX_SECCOMP_KILL, "kill");
	CHECK(sandbox_parse_seccomp("log") == SANDBOX_SECCOMP_LOG, "log");
	CHECK(sandbox_parse_seccomp("off") == SANDBOX_SECCOMP_OFF, "off");
	CHECK(sandbox_parse_seccomp("enforce") < 0 && sandbox_parse_seccomp("") < 0, "anything else refused");
	CHECK(exited_ok(under_filter(SANDBOX_SECCOMP_OFF, call_open_new_file)), "off loads nothing");
	unlink(scratch);
	struct sock_filter insn[256];
	int len = sandbox_seccomp_program(SANDBOX_SECCOMP_KILL, insn, 256);
	CHECK(len > 0 && len < 256, "the program fits (%d instructions)", len);
	CHECK(sandbox_seccomp_program(SANDBOX_SECCOMP_KILL, insn, 10) == -ENOSPC, "a short buffer is refused");
	CHECK(sandbox_seccomp_program(SANDBOX_SECCOMP_OFF, insn, 256) == -EINVAL, "off has no program");
}

static long status_field(const char *name) {
	char line[256];
	long value = -1;
	FILE *f = fopen("/proc/self/status", "r");
	if (!f)
		return -1;
	size_t n = strlen(name);
	while (fgets(line, sizeof(line), f))
		if (!strncmp(line, name, n) && line[n] == ':')
			value = strtol(line + n + 1, NULL, 16);
	fclose(f);
	return value;
}

/* The drop as OWL makes it under the helper: a non-root uid holding capabilities. A user
 * namespace gives us that without root (every capability, uid 65534 there: unmapped). */
static int drop_in_userns(void) {
	if (unshare(CLONE_NEWUSER) < 0)
		return 77; /* user namespaces off: skipped */
	if (status_field("CapEff") == 0)
		return 78;
	if (sandbox_drop_privileges() < 0)
		return 1;
	if (status_field("CapPrm") != (1L << CAP_NET_ADMIN) || status_field("CapEff") != (1L << CAP_NET_ADMIN))
		return 2;
	if (status_field("CapInh") != 0 || status_field("CapAmb") != 0)
		return 3;
	if (status_field("CapBnd") != (1L << CAP_NET_ADMIN)) /* CAP_SETPCAP in the namespace: emptied */
		return 4;
	if (status_field("NoNewPrivs") != 1 || prctl(PR_GET_DUMPABLE) != 0)
		return 5;
	/* and the filter on top, as OWL loads it */
	if (sandbox_seccomp(SANDBOX_SECCOMP_KILL) < 0)
		return 6;
	return 0;
}

static int drop_unprivileged(void) {
	if (sandbox_drop_privileges() < 0)
		return 1;
	if (status_field("CapPrm") != 0 || status_field("CapEff") != 0 || status_field("NoNewPrivs") != 1)
		return 2;
	return 0;
}

static void test_drop(void) {
	int status;
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0)
		_exit(drop_unprivileged());
	waitpid(pid, &status, 0);
	CHECK(exited_ok(status), "no capabilities to start with: the drop succeeds (exit %d)", WEXITSTATUS(status));

	pid = fork();
	if (pid == 0)
		_exit(drop_in_userns());
	waitpid(pid, &status, 0);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 77)
		printf("  (user namespaces unavailable: the capability drop is not checked)\n");
	else
		CHECK(exited_ok(status), "holding every capability: only CAP_NET_ADMIN is left (exit %d)",
		      WEXITSTATUS(status));
}

int main(void) {
	snprintf(scratch, sizeof(scratch), "/tmp/owl-sandbox-test.%d", (int) getpid());
	if (pipe(pipe_fds) < 0 || (sock_fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
		perror("setup");
		return 2;
	}
	if (!sandbox_seccomp_available()) {
		printf("test_sandbox: no allow-list on this architecture, skipped\n");
		return 0;
	}
	test_off_and_parse();
	test_kill_mode();
	test_log_mode();
	test_drop();
	unlink(scratch);
	printf("test_sandbox: %s (%d allowed calls)\n", failures ? "FAIL" : "ok", sandbox_seccomp_allowed_count());
	return failures ? 1 : 0;
}
