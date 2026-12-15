/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Small Linux wait4 parent. Keep its stdout for one usage object; the child
 * writes stdout and stderr to the already-open transcript descriptor. */
#define _DEFAULT_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static long long microseconds(struct timeval t) {
    return (long long)t.tv_sec * 1000000 + t.tv_usec;
}

int main(int argc, char **argv) {
    char *end;
    if (argc < 3) {
        fputs("usage: child-usage TRANSCRIPT_FD COMMAND [ARG...]\n", stderr);
        return 64;
    }
    errno = 0;
    long fd = strtol(argv[1], &end, 10);
    if (errno || *end || fd < 3 || fd > INT_MAX) return 64;
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 70;
    }
    if (pid == 0) {
        if (dup2((int)fd, STDOUT_FILENO) < 0 || dup2((int)fd, STDERR_FILENO) < 0) _exit(126);
        close((int)fd);
        execvp(argv[2], argv + 2);
        perror("execvp");
        _exit(127);
    }
    close((int)fd);
    int status;
    struct rusage usage;
    pid_t waited;
    do {
        waited = wait4(pid, &status, 0, &usage);
    } while (waited < 0 && errno == EINTR);
    if (waited != pid) {
        perror("wait4");
        return 70;
    }
    int rc = WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
    printf("{\"rss_kib\":%ld,\"user_us\":%lld,\"system_us\":%lld,\"exit\":%d}\n",
           usage.ru_maxrss, microseconds(usage.ru_utime), microseconds(usage.ru_stime), rc);
    return 0;
}
