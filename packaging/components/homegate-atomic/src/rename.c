/* Atomically publish or exchange private entries below the ACME account root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int private_dir(int fd)
{
    struct stat status;

    return fstat(fd, &status) == 0 && S_ISDIR(status.st_mode) &&
           status.st_uid == 0 && (status.st_mode & 07777) == 0700;
}

static int valid_name(const char *name)
{
    size_t length = strlen(name);

    return length > 0 && length <= 128 && strcmp(name, ".") && strcmp(name, "..") &&
           strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == length;
}

static int open_parent(int root, char *path, char **name)
{
    int current = dup(root);
    char *slash;

    while (current >= 0 && (slash = strchr(path, '/')) != NULL) {
        *slash = '\0';
        int next = valid_name(path) ? openat(current, path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
        close(current);
        if (next >= 0 && !private_dir(next)) {
            close(next);
            next = -1;
        }
        current = next;
        path = slash + 1;
    }
    if (current >= 0 && !valid_name(path)) {
        close(current);
        return -1;
    }
    *name = path;
    return current;
}

static int permitted(const char *path)
{
    return strlen(path) < 512 &&
           (!strncmp(path, "accounts/", 9) || !strncmp(path, "account-imports/", 16));
}

int main(int argc, char **argv)
{
    if (argc != 4 || geteuid() != 0 || !permitted(argv[2]) || !permitted(argv[3]))
        return 2;
    unsigned int flags;
    if (!strcmp(argv[1], "noreplace"))
        flags = RENAME_NOREPLACE;
    else if (!strcmp(argv[1], "exchange"))
        flags = RENAME_EXCHANGE;
    else
        return 2;

    int home = open("/etc/homegate", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (home < 0 || !private_dir(home))
        return 7;
    int root = openat(home, "acme", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0 || !private_dir(root))
        return 7;
    char *source;
    char *target;
    int from = open_parent(root, argv[2], &source);
    int to = open_parent(root, argv[3], &target);
    if (from < 0 || to < 0)
        return 7;
    if (syscall(SYS_renameat2, from, source, to, target, flags) == 0)
        return 0;
    return errno == EEXIST || errno == ENOTEMPTY ? 4 : 7;
}
