/*
 * A stand-in agent binary for ci/test-updater.sh and ci/test-updater-real.sh.
 *
 * The updater recognises the agent of a release by /proc/PID/exe, so the
 * process the service starts must be a real executable inside the release
 * tree (a script's /proc/PID/exe is its interpreter). This one runs the
 * fake_agent.sh beside it, passing its own PID first, and waits for it:
 * fake_agent.sh answers --version and --check-imports and writes the
 * progress and acked records in the agent's name.
 *
 * Build: gcc -static -O2 -o fake-agent ci/fake-agent.c
 */
#include <libgen.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    char exe[PATH_MAX];
    char script[PATH_MAX + 32];
    char pid[32];
    char **args;
    ssize_t n;
    pid_t child;
    int status;
    int i;

    n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n <= 0) {
        return 70;
    }
    exe[n] = '\0';
    snprintf(script, sizeof(script), "%s/fake_agent.sh", dirname(exe));
    snprintf(pid, sizeof(pid), "%ld", (long)getpid());
    args = calloc((size_t)argc + 4, sizeof(*args));
    if (args == NULL) {
        return 71;
    }
    args[0] = "sh";
    args[1] = script;
    args[2] = pid;
    for (i = 1; i < argc; i++) {
        args[i + 2] = argv[i];
    }
    child = fork();
    if (child < 0) {
        return 72;
    }
    if (child == 0) {
        execv("/bin/sh", args);
        _exit(127);
    }
    while (waitpid(child, &status, 0) < 0) {
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
