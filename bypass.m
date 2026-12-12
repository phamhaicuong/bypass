#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

__attribute__((constructor))
static void entry(void) {
    const char *home = getenv("HOME");
    if (!home) return;

    char path[1024];
    int len = snprintf(path, sizeof(path), "%s/Documents/m1nt_log.txt", home);
    if (len <= 0 || len >= (int)sizeof(path)) return;

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        const char msg[] = "[m1nt] ctor alive before 0xdead\n";
        write(fd, msg, sizeof(msg) - 1);
        close(fd);
    }
}
