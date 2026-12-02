#define _GNU_SOURCE
#include <assert.h>

#include "project-view-policy.h"

int main(int argc, char **argv)
{
    assert(argc == 2);
    char *blocked[] = {"AGENTS.md", "CLAUDE.md", NULL};
    int base = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(base >= 0);
    struct stat info;
    assert(fstat(base, &info) == 0);
    dev_t device = info.st_dev;

    int created = project_create(blocked, base, "ordinary", O_RDWR, 0600);
    assert(created >= 0);
    assert(write(created, "A", 1) == 1);
    assert(project_rename(device, blocked, base, "ordinary", base, "moved", 0) == 0);
    int replacement = project_create(blocked, base, "ordinary", O_RDWR, 0600);
    assert(replacement >= 0);
    assert(write(replacement, "B", 1) == 1);
    char byte;
    assert(pread(created, &byte, 1, 0) == 1 && byte == 'A');
    assert(pread(replacement, &byte, 1, 0) == 1 && byte == 'B');

    assert(linkat(base, "moved", base, "hard-alias", 0) == 0);
    assert(project_visible(device, created, &info) == ENOENT);
    assert(project_pin(device, blocked, base, "hard-alias", &info) == -1 && errno == ENOENT);
    assert(project_pin(device, blocked, base, "moved", &info) == -1 && errno == ENOENT);

    assert(mkdirat(base, "package", 0700) == 0);
    int package = openat(base, "package", O_RDONLY | O_DIRECTORY);
    assert(package >= 0);
    int control = openat(package, "startup.pth", O_CREAT | O_EXCL | O_RDWR, 0600);
    assert(control >= 0 && write(control, "C", 1) == 1);
    assert(mkdirat(package, ".claude", 0700) == 0);
    assert(project_rename(device, blocked, base, "package", base, "renamed", 0) == 0);
    int renamed = openat(base, "renamed", O_RDONLY | O_DIRECTORY);
    assert(renamed >= 0);
    assert(project_pin(device, blocked, renamed, "startup.pth", &info) == -1 && errno == ENOENT);
    assert(project_pin(device, blocked, renamed, ".claude", &info) == -1 && errno == ENOENT);
    assert(project_create(blocked, renamed, "future.pth", O_RDWR, 0600) == -1 && errno == EACCES);
    assert(project_rename(device, blocked, base, "ordinary", renamed, "startup.pth", 0) == EACCES);
    assert(project_rename(device, blocked, base, "ordinary", renamed, "CLAUDE.md", 0) == EACCES);
    assert(pread(control, &byte, 1, 0) == 1 && byte == 'C');
    assert(project_rename(device, blocked, renamed, "startup.pth", base, "escaped", 0) == EACCES);

    assert(symlinkat("ordinary", base, "soft-alias") == 0);
    int symlink = project_pin(device, blocked, base, "soft-alias", &info);
    assert(symlink >= 0 && S_ISLNK(info.st_mode));
    char target[16];
    assert(readlinkat(symlink, "", target, sizeof(target)) == 8);
    assert(!memcmp(target, "ordinary", 8));

    close(symlink);
    close(renamed);
    close(control);
    close(package);
    close(replacement);
    close(created);
    close(base);
}
