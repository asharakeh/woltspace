#ifndef WOLTSPACE_PROJECT_VIEW_POLICY_H
#define WOLTSPACE_PROJECT_VIEW_POLICY_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int project_name_allowed(char *const *blocked, const char *name)
{
    size_t length = strlen(name);
    if (!length || *name == '.' || strchr(name, '/') ||
        (length >= 4 && !strcmp(name + length - 4, ".pth")))
        return 0;
    for (; *blocked; ++blocked)
        if (!strcmp(name, *blocked))
            return 0;
    return 1;
}

static int project_visible(dev_t device, int fd, struct stat *info)
{
    if (fstat(fd, info) < 0)
        return errno;
    if (info->st_dev != device ||
        !(S_ISDIR(info->st_mode) || ((S_ISREG(info->st_mode) || S_ISLNK(info->st_mode)) &&
                                     info->st_nlink <= 1)))
        return ENOENT;
    return 0;
}

static int project_pin(dev_t device, char *const *blocked, int parent, const char *name, struct stat *info)
{
    if (!project_name_allowed(blocked, name)) {
        errno = ENOENT;
        return -1;
    }
    int fd = openat(parent, name, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    int error = project_visible(device, fd, info);
    if (!error)
        return fd;
    close(fd);
    errno = error;
    return -1;
}

static int project_create(char *const *blocked, int directory, const char *name, int flags, mode_t mode)
{
    if (!project_name_allowed(blocked, name)) {
        errno = EACCES;
        return -1;
    }
    return openat(directory, name, (flags & (O_ACCMODE | O_APPEND | O_SYNC | O_DSYNC)) |
                  O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode & 0777);
}

static int project_rename(dev_t device, char *const *blocked, int from, const char *name,
                          int to, const char *new_name, unsigned int flags)
{
    if (!project_name_allowed(blocked, name) || !project_name_allowed(blocked, new_name))
        return EACCES;
    if (flags & ~RENAME_NOREPLACE)
        return EINVAL;
    struct stat info;
    int old = project_pin(device, blocked, from, name, &info);
    if (old < 0)
        return errno;
    close(old);
    int existing = openat(to, new_name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (existing >= 0) {
        int error = project_visible(device, existing, &info);
        close(existing);
        if (error)
            return error;
    } else if (errno != ENOENT) {
        return errno;
    }
    return renameat2(from, name, to, new_name, flags) < 0 ? errno : 0;
}

#endif
