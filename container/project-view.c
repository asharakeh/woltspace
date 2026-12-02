#define _GNU_SOURCE
#define FUSE_USE_VERSION 35
#include <fuse_lowlevel.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

struct inode {
    struct inode *next;
    fuse_ino_t id;
    uint64_t references;
    int fd;
};

struct project {
    struct inode root;
    fuse_ino_t next_id;
    dev_t device;
    char **blocked;
};

static int allowed(struct project *project, const char *name)
{
    if (!*name || *name == '.' || strchr(name, '/'))
        return 0;
    for (char **blocked = project->blocked; *blocked; ++blocked)
        if (!strcmp(name, *blocked))
            return 0;
    return 1;
}

static int visible(struct project *project, int fd, struct stat *info)
{
    if (fstat(fd, info) < 0)
        return errno;
    if (info->st_dev != project->device ||
        !(S_ISDIR(info->st_mode) || ((S_ISREG(info->st_mode) || S_ISLNK(info->st_mode)) &&
                                     info->st_nlink <= 1)))
        return ENOENT;
    return 0;
}

static int inode_fd(struct project *project, fuse_ino_t id)
{
    for (struct inode *node = &project->root; node; node = node->next)
        if (node->id == id)
            return node->fd;
    errno = ESTALE;
    return -1;
}

static int pin_name(struct project *project, int parent, const char *name, struct stat *info)
{
    if (!allowed(project, name)) {
        errno = ENOENT;
        return -1;
    }
    int fd = openat(parent, name, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    int error = visible(project, fd, info);
    if (!error)
        return fd;
    close(fd);
    errno = error;
    return -1;
}

static int reopen(int fd, int flags)
{
    char name[64];
    snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
    return open(name, flags | O_CLOEXEC);
}

static struct inode *record(struct project *project, int fd, struct stat *info, struct fuse_entry_param *entry)
{
    for (struct inode *node = &project->root; node; node = node->next) {
        struct stat previous;
        if (fstat(node->fd, &previous) == 0 && previous.st_dev == info->st_dev && previous.st_ino == info->st_ino) {
            if (node != &project->root)
                ++node->references;
            close(fd);
            entry->ino = node->id;
            entry->attr = *info;
            return node;
        }
    }
    struct inode *node = malloc(sizeof(*node));
    if (!node) {
        close(fd);
        return NULL;
    }
    *node = (struct inode){project->root.next, ++project->next_id, 1, fd};
    project->root.next = node;
    entry->ino = node->id;
    entry->attr = *info;
    return node;
}

static void forget_inode(struct project *project, fuse_ino_t id, uint64_t count)
{
    for (struct inode **slot = &project->root.next; *slot; slot = &(*slot)->next) {
        struct inode *node = *slot;
        if (node->id != id)
            continue;
        if (node->references <= count) {
            *slot = node->next;
            close(node->fd);
            free(node);
        } else {
            node->references -= count;
        }
        return;
    }
}

static void lookup(fuse_req_t req, fuse_ino_t parent, const char *name)
{
    struct project *project = fuse_req_userdata(req);
    struct fuse_entry_param entry = {0};
    int fd = pin_name(project, inode_fd(project, parent), name, &entry.attr);
    if (fd < 0)
        return (void)fuse_reply_err(req, errno);
    struct inode *node = record(project, fd, &entry.attr, &entry);
    if (!node)
        return (void)fuse_reply_err(req, ENOMEM);
    if (fuse_reply_entry(req, &entry))
        forget_inode(project, node->id, 1);
}

static void forget(fuse_req_t req, fuse_ino_t id, uint64_t count)
{
    forget_inode(fuse_req_userdata(req), id, count);
    fuse_reply_none(req);
}

static void getattr(fuse_req_t req, fuse_ino_t id, struct fuse_file_info *fi)
{
    (void)fi;
    struct project *project = fuse_req_userdata(req);
    struct stat info;
    int error = visible(project, inode_fd(project, id), &info);
    if (error)
        return (void)fuse_reply_err(req, error);
    fuse_reply_attr(req, &info, 0);
}

static void read_link(fuse_req_t req, fuse_ino_t id)
{
    struct project *project = fuse_req_userdata(req);
    int fd = inode_fd(project, id);
    struct stat info;
    int error = visible(project, fd, &info);
    if (error || !S_ISLNK(info.st_mode))
        return (void)fuse_reply_err(req, error ? error : EINVAL);
    char target[PATH_MAX];
    ssize_t size = readlinkat(fd, "", target, sizeof(target) - 1);
    if (size < 0 || size == sizeof(target) - 1)
        return (void)fuse_reply_err(req, size < 0 ? errno : ENAMETOOLONG);
    target[size] = 0;
    fuse_reply_readlink(req, target);
}

static void open_file(fuse_req_t req, fuse_ino_t id, struct fuse_file_info *fi)
{
    struct project *project = fuse_req_userdata(req);
    int pin = inode_fd(project, id);
    struct stat info;
    int error = visible(project, pin, &info);
    if (error || !S_ISREG(info.st_mode))
        return (void)fuse_reply_err(req, error ? error : EINVAL);
    int fd = reopen(pin, fi->flags & (O_ACCMODE | O_APPEND | O_TRUNC | O_SYNC | O_DSYNC));
    if (fd < 0)
        return (void)fuse_reply_err(req, errno);
    fi->fh = fd;
    fi->direct_io = 1;
    if (fuse_reply_open(req, fi))
        close(fd);
}

static void create(fuse_req_t req, fuse_ino_t parent, const char *name, mode_t mode, struct fuse_file_info *fi)
{
    struct project *project = fuse_req_userdata(req);
    if (!allowed(project, name))
        return (void)fuse_reply_err(req, EACCES);
    int directory = inode_fd(project, parent);
    int fd = openat(directory, name, (fi->flags & (O_ACCMODE | O_APPEND | O_SYNC | O_DSYNC)) |
                    O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode & 0777);
    if (fd < 0)
        return (void)fuse_reply_err(req, errno);
    struct fuse_entry_param entry = {0};
    int pin = pin_name(project, directory, name, &entry.attr);
    if (pin < 0) {
        int error = errno;
        close(fd);
        return (void)fuse_reply_err(req, error);
    }
    struct inode *node = record(project, pin, &entry.attr, &entry);
    if (!node) {
        close(fd);
        return (void)fuse_reply_err(req, ENOMEM);
    }
    fi->fh = fd;
    fi->direct_io = 1;
    if (fuse_reply_create(req, &entry, fi)) {
        forget_inode(project, node->id, 1);
        close(fd);
    }
}

static void read_file(fuse_req_t req, fuse_ino_t id, size_t size, off_t offset, struct fuse_file_info *fi)
{
    (void)id;
    struct stat info;
    int error = visible(fuse_req_userdata(req), (int)fi->fh, &info);
    if (error)
        return (void)fuse_reply_err(req, error);
    char *buffer = malloc(size ? size : 1);
    if (!buffer)
        return (void)fuse_reply_err(req, ENOMEM);
    ssize_t bytes = pread((int)fi->fh, buffer, size, offset);
    if (bytes < 0)
        fuse_reply_err(req, errno);
    else
        fuse_reply_buf(req, buffer, bytes);
    free(buffer);
}

static void write_file(fuse_req_t req, fuse_ino_t id, const char *data, size_t size,
                       off_t offset, struct fuse_file_info *fi)
{
    (void)id;
    struct stat info;
    int error = visible(fuse_req_userdata(req), (int)fi->fh, &info);
    if (error)
        return (void)fuse_reply_err(req, error);
    ssize_t bytes = pwrite((int)fi->fh, data, size, offset);
    if (bytes < 0)
        return (void)fuse_reply_err(req, errno);
    fuse_reply_write(req, bytes);
}

static void release_file(fuse_req_t req, fuse_ino_t id, struct fuse_file_info *fi)
{
    (void)id;
    fuse_reply_err(req, close((int)fi->fh) < 0 ? errno : 0);
}

static void sync_file(fuse_req_t req, fuse_ino_t id, int data_only, struct fuse_file_info *fi)
{
    (void)id;
    int result = data_only ? fdatasync((int)fi->fh) : fsync((int)fi->fh);
    fuse_reply_err(req, result < 0 ? errno : 0);
}

static void make_dir(fuse_req_t req, fuse_ino_t parent, const char *name, mode_t mode)
{
    struct project *project = fuse_req_userdata(req);
    if (!allowed(project, name))
        return (void)fuse_reply_err(req, EACCES);
    if (mkdirat(inode_fd(project, parent), name, mode & 0777) < 0)
        return (void)fuse_reply_err(req, errno);
    lookup(req, parent, name);
}

static void make_link(fuse_req_t req, const char *target, fuse_ino_t parent, const char *name)
{
    struct project *project = fuse_req_userdata(req);
    if (!allowed(project, name))
        return (void)fuse_reply_err(req, EACCES);
    if (symlinkat(target, inode_fd(project, parent), name) < 0)
        return (void)fuse_reply_err(req, errno);
    lookup(req, parent, name);
}

static void remove_name(fuse_req_t req, fuse_ino_t parent, const char *name, int flags)
{
    struct project *project = fuse_req_userdata(req);
    int directory = inode_fd(project, parent);
    struct stat info;
    int fd = pin_name(project, directory, name, &info);
    if (fd < 0)
        return (void)fuse_reply_err(req, errno);
    close(fd);
    fuse_reply_err(req, unlinkat(directory, name, flags) < 0 ? errno : 0);
}

static void remove_file(fuse_req_t req, fuse_ino_t parent, const char *name)
{
    remove_name(req, parent, name, 0);
}

static void remove_dir(fuse_req_t req, fuse_ino_t parent, const char *name)
{
    remove_name(req, parent, name, AT_REMOVEDIR);
}

static void rename_name(fuse_req_t req, fuse_ino_t parent, const char *name,
                        fuse_ino_t destination, const char *new_name, unsigned int flags)
{
    struct project *project = fuse_req_userdata(req);
    if (!allowed(project, name) || !allowed(project, new_name))
        return (void)fuse_reply_err(req, EACCES);
    if (flags & ~RENAME_NOREPLACE)
        return (void)fuse_reply_err(req, EINVAL);
    int from = inode_fd(project, parent);
    int to = inode_fd(project, destination);
    struct stat info;
    int old = pin_name(project, from, name, &info);
    if (old < 0)
        return (void)fuse_reply_err(req, errno);
    close(old);
    int existing = openat(to, new_name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (existing >= 0) {
        int error = visible(project, existing, &info);
        close(existing);
        if (error)
            return (void)fuse_reply_err(req, error);
    } else if (errno != ENOENT) {
        return (void)fuse_reply_err(req, errno);
    }
    fuse_reply_err(req, renameat2(from, name, to, new_name, flags) < 0 ? errno : 0);
}

static void set_attributes(fuse_req_t req, fuse_ino_t id, struct stat *attr, int change,
                           struct fuse_file_info *fi)
{
    (void)fi;
    struct project *project = fuse_req_userdata(req);
    int pin = inode_fd(project, id);
    struct stat info;
    int error = visible(project, pin, &info);
    if (error || S_ISLNK(info.st_mode) || (change & (FUSE_SET_ATTR_UID | FUSE_SET_ATTR_GID)))
        return (void)fuse_reply_err(req, error ? error : EPERM);
    int fd = reopen(pin, change & FUSE_SET_ATTR_SIZE ? O_WRONLY : O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return (void)fuse_reply_err(req, errno);
    if ((change & FUSE_SET_ATTR_SIZE) && ftruncate(fd, attr->st_size) < 0)
        error = errno;
    if (!error && (change & FUSE_SET_ATTR_MODE) && fchmod(fd, attr->st_mode & 0777) < 0)
        error = errno;
    struct timespec times[] = {
        change & FUSE_SET_ATTR_ATIME_NOW ? (struct timespec){.tv_nsec = UTIME_NOW} :
        change & FUSE_SET_ATTR_ATIME ? attr->st_atim : (struct timespec){.tv_nsec = UTIME_OMIT},
        change & FUSE_SET_ATTR_MTIME_NOW ? (struct timespec){.tv_nsec = UTIME_NOW} :
        change & FUSE_SET_ATTR_MTIME ? attr->st_mtim : (struct timespec){.tv_nsec = UTIME_OMIT},
    };
    if (!error && (times[0].tv_nsec != UTIME_OMIT || times[1].tv_nsec != UTIME_OMIT)
        && futimens(fd, times) < 0)
        error = errno;
    if (!error)
        error = visible(project, fd, &info);
    close(fd);
    if (error)
        return (void)fuse_reply_err(req, error);
    fuse_reply_attr(req, &info, 0);
}

static void open_directory(fuse_req_t req, fuse_ino_t id, struct fuse_file_info *fi)
{
    int pin = inode_fd(fuse_req_userdata(req), id);
    int fd = reopen(pin, O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        return (void)fuse_reply_err(req, errno);
    DIR *directory = fdopendir(fd);
    if (!directory) {
        int error = errno;
        close(fd);
        return (void)fuse_reply_err(req, error);
    }
    fi->fh = (uintptr_t)directory;
    if (fuse_reply_open(req, fi))
        closedir(directory);
}

static void read_directory(fuse_req_t req, fuse_ino_t id, size_t size, off_t offset,
                           struct fuse_file_info *fi)
{
    (void)id;
    struct project *project = fuse_req_userdata(req);
    DIR *directory = (DIR *)(uintptr_t)fi->fh;
    char *buffer = malloc(size ? size : 1);
    if (!buffer)
        return (void)fuse_reply_err(req, ENOMEM);
    seekdir(directory, offset);
    size_t used = 0;
    int error = 0;
    while (used < size) {
        errno = 0;
        struct dirent *row = readdir(directory);
        if (!row) {
            error = errno;
            break;
        }
        struct stat info;
        int fd = pin_name(project, dirfd(directory), row->d_name, &info);
        if (fd < 0) {
            if (errno == ENOENT)
                continue;
            error = errno;
            break;
        }
        close(fd);
        size_t length = fuse_add_direntry(req, buffer + used, size - used,
                                          row->d_name, &info, telldir(directory));
        if (length > size - used)
            break;
        used += length;
    }
    if (error)
        fuse_reply_err(req, error);
    else
        fuse_reply_buf(req, buffer, used);
    free(buffer);
}

static void release_directory(fuse_req_t req, fuse_ino_t id, struct fuse_file_info *fi)
{
    (void)id;
    fuse_reply_err(req, closedir((DIR *)(uintptr_t)fi->fh) < 0 ? errno : 0);
}

static const struct fuse_lowlevel_ops operations = {
    .lookup = lookup, .forget = forget, .getattr = getattr, .setattr = set_attributes, .readlink = read_link,
    .open = open_file, .create = create, .read = read_file, .write = write_file,
    .release = release_file, .fsync = sync_file,
    .mkdir = make_dir, .symlink = make_link, .unlink = remove_file, .rmdir = remove_dir,
    .rename = rename_name, .opendir = open_directory, .readdir = read_directory,
    .releasedir = release_directory,
};

int main(int argc, char **argv)
{
    if (argc < 5)
        return 2;
    pid_t supervisor = getppid();
    int backing = atoi(argv[4]);
    struct project project = {
        .root = {.id = FUSE_ROOT_ID, .fd = backing},
        .next_id = FUSE_ROOT_ID,
        .blocked = &argv[5],
    };
    struct stat root;
    if (fstat(project.root.fd, &root) < 0 || !S_ISDIR(root.st_mode))
        return 2;
    project.device = root.st_dev;
    char *options[] = {argv[0], "-o", "allow_other,default_permissions,nosuid,nodev"};
    struct fuse_args args = FUSE_ARGS_INIT(3, options);
    struct fuse_session *session = fuse_session_new(&args, &operations, sizeof(operations), &project);
    if (!session)
        return 2;
    int status = 1;
    if (unshare(CLONE_NEWNET) == 0 && fuse_session_mount(session, argv[1]) == 0) {
        if (setgroups(0, NULL) == 0 &&
            setgid(strtoul(argv[3], NULL, 10)) == 0 &&
            setuid(strtoul(argv[2], NULL, 10)) == 0 &&
            prctl(PR_SET_PDEATHSIG, SIGKILL, 0L, 0L, 0L) == 0 &&
            getppid() == supervisor &&
            write(STDOUT_FILENO, "R", 1) == 1)
            status = fuse_session_loop(session) != 0;
        fuse_session_unmount(session);
    }
    fuse_session_destroy(session);
    fuse_opt_free_args(&args);
    return status;
}
