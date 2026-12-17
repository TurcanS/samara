/* sctrace: which system calls a program makes once its seccomp filter is loaded. A small
 * ptrace(2) tracer (strace is not always installed, and needs no root for a child of ours):
 * it runs the command, waits for its first seccomp(SECCOMP_SET_MODE_FILTER) to return, then
 * counts every system call after it, with the ioctl request, the mmap/mprotect protection and
 * the tgkill target noted. Used by tests/owl/trace.sh to derive OWL's allow-list (daemon/sandbox.c).
 *
 *   sctrace OUTFILE command args...      # OUTFILE: "nr count [detail]" lines
 */
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <linux/elf.h>
#include <linux/ptrace.h>

#define MAX_NR 1024
#define MAX_DETAIL 64

struct detail {
	unsigned long nr, value;
	unsigned long count;
};

static unsigned long counts[MAX_NR];
static struct detail details[MAX_DETAIL];
static int n_details;

static void note(unsigned long nr, unsigned long value) {
	for (int i = 0; i < n_details; i++)
		if (details[i].nr == nr && details[i].value == value) {
			details[i].count++;
			return;
		}
	if (n_details < MAX_DETAIL)
		details[n_details++] = (struct detail) {nr, value, 1};
}

/* The system call number and its first three arguments, at a syscall-entry stop. */
static int regs_of(pid_t pid, unsigned long *nr, unsigned long args[3]) {
	struct ptrace_syscall_info info;
	if (ptrace(PTRACE_GET_SYSCALL_INFO, pid, sizeof(info), &info) <= 0)
		return -1;
	if (info.op != PTRACE_SYSCALL_INFO_ENTRY)
		return 1;
	*nr = info.entry.nr;
	for (int i = 0; i < 3; i++)
		args[i] = info.entry.args[i];
	return 0;
}

int main(int argc, char **argv) {
	if (argc < 3) {
		fprintf(stderr, "usage: sctrace OUTFILE command args...\n");
		return 2;
	}
	pid_t child = fork();
	if (child == 0) {
		ptrace(PTRACE_TRACEME, 0, 0, 0);
		raise(SIGSTOP);
		execvp(argv[2], argv + 2);
		perror("execvp");
		_exit(127);
	}
	int status, recording = 0, in_filter = 0, rc = 0;
	waitpid(child, &status, 0);
	ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL);
	ptrace(PTRACE_SYSCALL, child, 0, 0);
	for (;;) {
		if (waitpid(child, &status, 0) < 0)
			break;
		if (WIFEXITED(status)) {
			rc = WEXITSTATUS(status);
			break;
		}
		if (WIFSIGNALED(status)) {
			fprintf(stderr, "sctrace: child killed by signal %d\n", WTERMSIG(status));
			rc = 128 + WTERMSIG(status);
			break;
		}
		int sig = 0;
		if (WIFSTOPPED(status) && WSTOPSIG(status) == (SIGTRAP | 0x80)) {
			unsigned long nr, args[3];
			int r = regs_of(child, &nr, args);
			if (r == 0) {
				if (recording && nr < MAX_NR) {
					counts[nr]++;
					if (nr == SYS_ioctl)
						note(nr, args[1] & 0xffffffffUL);
					else if (nr == SYS_mmap || nr == SYS_mprotect)
						note(nr, args[2]);
					else if (nr == SYS_tgkill || nr == SYS_kill)
						note(nr, args[0] == (unsigned long) child ? 0 : args[0]);
				}
				in_filter = nr == SYS_seccomp && args[0] == 1 /* SECCOMP_SET_MODE_FILTER */;
			} else if (r == 1 && in_filter) {
				recording = 1; /* the filter's own seccomp() returned */
				in_filter = 0;
			}
		} else if (WIFSTOPPED(status) && !(status >> 16) && WSTOPSIG(status) != SIGTRAP) {
			sig = WSTOPSIG(status); /* pass signals (SIGUSR1, SIGTERM) on; not our own stops */
		}
		ptrace(PTRACE_SYSCALL, child, 0, sig);
	}
	FILE *out = fopen(argv[1], "w");
	if (!out) {
		perror(argv[1]);
		return 2;
	}
	for (int nr = 0; nr < MAX_NR; nr++)
		if (counts[nr])
			fprintf(out, "%d %lu\n", nr, counts[nr]);
	for (int i = 0; i < n_details; i++)
		fprintf(out, "%lu %lu detail 0x%lx\n", details[i].nr, details[i].count, details[i].value);
	fclose(out);
	if (!recording)
		fprintf(stderr, "sctrace: the command never loaded a seccomp filter\n");
	return rc;
}
