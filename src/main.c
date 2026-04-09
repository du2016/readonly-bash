/*
  The general structure and some code is taken from: http://man7.org/linux/man-pages/man7/user_namespaces.7.html
  Introduction to namespaces: https://www.toptal.com/linux/separation-anxiety-isolating-your-system-with-linux-namespaces
  Other important sources:
    - https://www.ibm.com/developerworks/library/l-mount-namespaces/
*/

#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <limits.h>
#include <getopt.h>
#include <string.h>
#include <alloca.h>
#include <stdbool.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <grp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <dirent.h>
#include <linux/capability.h>
#include <sys/capability.h>

extern int pivot_root(const char *, const char *);

const char usage_string[] = "\
Usage: %s [OPTION] NEWROOT [COMMAND [ARG]...]\n\
   or: %s [OPTION]\n\
OPTION:\n\
  -v,  --volume          Bind mount a directory into a path under NEWROOT.\n\
                         Syntax: SOURCE:DEST[:OPT] where DEST is relative to\n\
                         NEWROOT. OPT may be 'ro' (read-only), 'rw' (read/write).\n\
                         This option may be specified multiple times.\n\
                         Example values: /home/$USER/private:/mnt\n\
                                         /home/$USER/private:/mnt:ro  # for read-only\n\
  -o,  --old-root=/mnt   Where pivot_root should mount the old root before\n\
                         unmounting it. Path is relative to NEWROOT.\n\
  -r   --read-only       Mount NEWROOT as read-only.\n\
  -R   --read-only-all   Remount all mount points as read-only. Requires root.\n\
                         Useful when NEWROOT is / (the current root).\n\
  -k   --keep-old-root   Do not unmount old-root after pivot_root.\n\
  -M   --uid-map         Specify uid-map. See user_namespaces(7) and subuid(5)\n\
                         for details.\n\
  -G   --gid-map         Specify gid-map. See user_namespaces(7) and subgid(5)\n\
                         for details.\n\
  -n   --net             Create a new network namespace.\n\
  -i   --ipc             Create a new IPC namespace.\n\
  -s   --seccomp         Apply seccomp filter to block dangerous syscalls\n\
                         (kill, ptrace, reboot, module loading, etc.).\n\
                         Useful when running as root to prevent signal-based\n\
                         attacks while keeping full read access.\n\
  -S   --keep-root       Do not drop root privileges after setup. Allows\n\
                         reading all files (e.g. /root, /etc/shadow).\n\
                         Must be used with -s (seccomp) for safety.\n\
  -h,  --help\n\
\n\
If no COMMAND is given, run '${SHELL} -i' (default: '%s -i')\n\
\n\
Examples:\n\
    %s -R / /bin/bash          # Enter current root as fully read-only\n\
    %s -R -n / /bin/bash       # Read-only with network isolation\n\
    %s -R -n -i -s / /bin/bash # Full isolation for AIOps (recommended)\n\
\n\
";

char *default_shell() {
  // Don't trust SHELL env var when running setuid
  if(getuid() != geteuid()) {
    return "/bin/bash";
  }
  char *sh = getenv("SHELL");
  if(sh == NULL) {
    sh = "/bin/sh";
  }
  return sh;
}

void print_usage(char *exec_name) {
  printf(usage_string, exec_name, exec_name, default_shell(), exec_name, exec_name, exec_name);
}

#define STACK_SIZE (1024*1024)

static char child_stack[STACK_SIZE];

typedef struct mount mount_args;
struct mount {
  mount_args *next;
  char *source;
  char *target;
  char *filesystemtype;
  unsigned long mountflags;
  const void *data;
};

typedef struct args nsroot_args;
struct args {
  int pipe_fd[2];
  char **argv;
  char *new_root;
  char *old_root;
  char *uid_map;
  char *gid_map;
  enum {SR_PIVOT_ROOT, SR_CHROOT, SR_BIND_READONLY} switch_root_method;
  mount_args *user_bind_mounts;
  unsigned int clone_flags;
  bool read_only_root;
  bool read_only_all;
  bool keep_old_root;
  bool seccomp;
  bool keep_root;
};

mount_args define_bind_mount(char *source, char *target) {
  mount_args m = {
    .next = NULL,
    .source = source,
    .target = target,
    .filesystemtype = NULL,
    .mountflags = MS_BIND,
    .data = NULL,
  };
  return m;
}

void fail(char *what) {
  fprintf(stderr, "Error: %s failed (errno: %d): %s\n", what, errno, strerror(errno));
  exit(1);
}

int join_paths(char *buffer, int size, char *a, char *b) {
  if(b[0] == '/') {
    b++;
  }
  int a_len = strlen(a);
  if(a[a_len-1] == '/') a[a_len-1] = 0x0;
  int ret = snprintf(buffer, size, "%s/%s", a, b);
  if (ret < 0 || ret >= size) {
    return -1;
  } else {
    return 0;
  }
}

int mount_all(mount_args *mo, char *source_prefix, char *target_prefix) {
  int ret;
  for(mount_args *m = mo; m != NULL; m = m->next) {
    char source_path_buf[PATH_MAX];
    char target_path_buf[PATH_MAX];
    char *source_path = m->source;
    char *target_path = m->target;
    if(source_prefix != NULL) {
      if(join_paths(source_path_buf, sizeof(source_path_buf), source_prefix, m->source)) {
        return -1;
      }
      source_path = source_path_buf;
    }
    if(target_prefix != NULL) {
      if(join_paths(target_path_buf, sizeof(target_path_buf), target_prefix, m->target)) {
        return -1;
      }
      target_path = target_path_buf;
    }
    ret = mount(source_path, target_path, m->filesystemtype, m->mountflags, m->data);
    if(ret) return ret;
    if (m->mountflags & MS_RDONLY) {
      ret = mount("", target_path, NULL, MS_RDONLY | MS_REMOUNT | MS_BIND, NULL);
      if(ret) return ret;
    }
  }
  return 0;
}

void insert_mount(mount_args **mounts, mount_args *new_mount) {
  new_mount->next = *mounts;
  *mounts = new_mount;
}

/*
 * Parse /proc/mounts and remount every mount point as read-only.
 * Called inside a new mount namespace with real root privileges.
 */
void remount_all_readonly() {
  FILE *f = fopen("/proc/mounts", "r");
  if(f == NULL) fail("open /proc/mounts");

  char line[PATH_MAX + 256];
  char mount_points[1024][PATH_MAX];
  int count = 0;

  while(fgets(line, sizeof(line), f) != NULL && count < 1024) {
    char device[PATH_MAX], mountpoint[PATH_MAX];
    if(sscanf(line, "%s %s", device, mountpoint) == 2) {
      strncpy(mount_points[count], mountpoint, PATH_MAX - 1);
      mount_points[count][PATH_MAX - 1] = '\0';
      count++;
    }
  }
  fclose(f);

  // Remount in reverse order (deepest first)
  int critical_failures = 0;
  for(int i = count - 1; i >= 0; i--) {
    errno = 0;
    if(mount("", mount_points[i], NULL, MS_RDONLY | MS_REMOUNT | MS_BIND, NULL)) {
      errno = 0;
      if(mount("", mount_points[i], NULL, MS_RDONLY | MS_REMOUNT, NULL)) {
        fprintf(stderr, "Warning: could not remount %s as read-only: %s\n",
                mount_points[i], strerror(errno));
        // Real filesystems (not virtual like cgroup/pstore) failing is critical
        if(strcmp(mount_points[i], "/") == 0 ||
           strncmp(mount_points[i], "/home", 5) == 0 ||
           strncmp(mount_points[i], "/tmp", 4) == 0 ||
           strncmp(mount_points[i], "/var", 4) == 0 ||
           strncmp(mount_points[i], "/opt", 4) == 0 ||
           strncmp(mount_points[i], "/usr", 4) == 0 ||
           strncmp(mount_points[i], "/etc", 4) == 0) {
          critical_failures++;
        }
      }
    }
  }
  if(critical_failures > 0) {
    fprintf(stderr, "Error: %d critical mount point(s) could not be made read-only. Aborting.\n",
            critical_failures);
    exit(1);
  }
}

/*
 * Mask dangerous device files by bind-mounting /dev/null over them.
 * This prevents root from reading raw disk data (/dev/sda etc.),
 * physical memory (/dev/mem, /dev/kmem), or I/O ports (/dev/port).
 * Must be called BEFORE remount_all_readonly() since bind mount requires rw.
 */
void mask_dangerous_devices() {
  // Static list of known dangerous devices
  const char *dangerous_devices[] = {
    "/dev/mem", "/dev/kmem", "/dev/port",
    "/dev/kcore",
    "/proc/sysrq-trigger",
    "/proc/kcore",
    NULL
  };

  for(int i = 0; dangerous_devices[i] != NULL; i++) {
    struct stat st;
    if(stat(dangerous_devices[i], &st) == 0) {
      if(mount("/dev/null", dangerous_devices[i], NULL, MS_BIND, NULL)) {
        fprintf(stderr, "Warning: could not mask %s: %s\n",
                dangerous_devices[i], strerror(errno));
      }
    }
  }

  // Mask all block devices in /dev (sda, sdb, vda, nvme*, etc.)
  DIR *dev_dir = opendir("/dev");
  if(dev_dir == NULL) return;

  struct dirent *entry;
  char path[PATH_MAX];
  while((entry = readdir(dev_dir)) != NULL) {
    snprintf(path, sizeof(path), "/dev/%s", entry->d_name);
    struct stat st;
    if(stat(path, &st) == 0 && S_ISBLK(st.st_mode)) {
      if(mount("/dev/null", path, NULL, MS_BIND, NULL)) {
        fprintf(stderr, "Warning: could not mask block device %s: %s\n",
                path, strerror(errno));
      }
    }
  }
  closedir(dev_dir);
}

/*
 * Install a seccomp-bpf filter that blocks dangerous syscalls.
 * Uses a blacklist approach: block kill/ptrace/reboot/module/time/swap,
 * allow everything else. This is practical for interactive shells where
 * a whitelist would be too fragile.
 */
void install_seccomp_filter() {
  struct sock_filter filter[] = {
    /* Load syscall number */
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),

    /* Block signal sending (kill, tkill, tgkill) */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_kill,   0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_tkill,  0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_tgkill, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Block ptrace (prevent debugging/injecting other processes) */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ptrace, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Block reboot */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_reboot, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Block kernel module loading/unloading */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_init_module,   0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_finit_module,  0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_delete_module, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Block system time modification */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_settimeofday,  0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_settime, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Block swap manipulation */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_swapon,  0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_swapoff, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Block mount/umount (prevent remounting rw or detaching mounts) */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mount,   0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_umount2,  0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Block namespace escape (prevent creating new namespaces or joining others) */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_unshare, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setns,   0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Block scheduling priority manipulation (prevent starving other processes) */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ioprio_set,        0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_sched_setscheduler, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setpriority,       0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Block kernel keyring access */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_keyctl,       0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_add_key,      0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_request_key,  0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Block eBPF program loading */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_bpf,          0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

    /* Allow everything else */
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };

  struct sock_fprog prog = {
    .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
    .filter = filter,
  };

  if(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) {
    fail("prctl(NO_NEW_PRIVS)");
  }

  if(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) {
    fail("prctl(SECCOMP)");
  }
}

/*
 * SR_BIND_READONLY mode: uses unshare() instead of clone().
 * Much simpler - just unshare mount namespace, remount everything ro, exec.
 */
int run_readonly(nsroot_args *args) {
  // Save the real uid/gid before doing privileged operations
  uid_t real_uid = getuid();
  gid_t real_gid = getgid();

  int unshare_flags = CLONE_NEWNS;
  if(args->clone_flags & CLONE_NEWNET) unshare_flags |= CLONE_NEWNET;
  if(args->clone_flags & CLONE_NEWIPC) unshare_flags |= CLONE_NEWIPC;

  if(unshare(unshare_flags)) {
    fail("unshare");
  }

  // Make all mounts private so remounts don't propagate to the host
  if(mount("", "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
    fail("make mounts private");
  }

  // Mask dangerous device files before going read-only
  mask_dangerous_devices();

  // Remount everything read-only
  remount_all_readonly();

  // -S (keep-root) requires -s (seccomp) for safety
  if(args->keep_root && !args->seccomp) {
    fprintf(stderr, "Error: --keep-root (-S) requires --seccomp (-s) for safety.\n");
    exit(1);
  }

  if(!args->keep_root) {
    // Drop privileges BEFORE exec - critical for setuid safety
    // Clear supplementary groups first
    if(real_uid != 0) {
      if(setgroups(0, NULL)) {
        fail("setgroups to clear supplementary groups");
      }
    }
    if(setgid(real_gid)) {
      fail("setgid to drop privileges");
    }
    if(setuid(real_uid)) {
      fail("setuid to drop privileges");
    }
    // Verify privileges were actually dropped
    if(real_uid != 0) {
      if(getuid() == 0 || geteuid() == 0 || getgid() == 0 || getegid() == 0) {
        fprintf(stderr, "Error: failed to fully drop root privileges\n");
        exit(1);
      }
    }
  } else {
    // Keep-root mode: drop to real uid but retain DAC_READ_SEARCH capability.
    // This allows reading all files (like root) while keeping uid non-zero
    // so that RLIMIT_NPROC is enforced by the kernel (root ignores nproc).

    // First, set the keep-caps flag so capabilities survive uid change
    if(prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0)) {
      fail("prctl(PR_SET_KEEPCAPS)");
    }

    // Drop supplementary groups
    if(setgroups(0, NULL)) {
      fail("setgroups for keep-root");
    }

    // Drop to real uid/gid (capabilities are preserved due to KEEPCAPS)
    if(setgid(real_gid)) {
      fail("setgid for keep-root");
    }
    if(setuid(real_uid)) {
      fail("setuid for keep-root");
    }

    // Now set only the capabilities we need: DAC_READ_SEARCH
    // This bypasses file read permission checks and directory traverse checks
    cap_t caps = cap_init();
    if(caps == NULL) {
      fail("cap_init");
    }
    cap_value_t cap_list[] = { CAP_DAC_READ_SEARCH };
    if(cap_set_flag(caps, CAP_EFFECTIVE, 1, cap_list, CAP_SET)) {
      fail("cap_set_flag(EFFECTIVE)");
    }
    if(cap_set_flag(caps, CAP_PERMITTED, 1, cap_list, CAP_SET)) {
      fail("cap_set_flag(PERMITTED)");
    }
    if(cap_set_flag(caps, CAP_INHERITABLE, 1, cap_list, CAP_SET)) {
      fail("cap_set_flag(INHERITABLE)");
    }
    if(cap_set_proc(caps)) {
      fail("cap_set_proc");
    }
    cap_free(caps);

    // Set ambient capability so it survives execvp into bash
    if(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_DAC_READ_SEARCH, 0, 0)) {
      fail("prctl(PR_CAP_AMBIENT_RAISE)");
    }

    fprintf(stderr, "\033[1;33m[readonly-bash] Running as uid %d with DAC_READ_SEARCH capability (--keep-root). "
            "Can read all files. Seccomp will restrict dangerous syscalls.\033[0m\n", real_uid);
  }

  // Clear dangerous environment variables
  unsetenv("LD_PRELOAD");
  unsetenv("LD_LIBRARY_PATH");
  unsetenv("LD_AUDIT");
  unsetenv("LD_DEBUG");
  unsetenv("LD_DYNAMIC_WEAK");
  unsetenv("LD_ORIGIN_PATH");
  unsetenv("LD_PROFILE");
  unsetenv("LD_SHOW_AUXV");
  unsetenv("LD_USE_LOAD_BIAS");
  unsetenv("BASH_ENV");
  unsetenv("ENV");
  unsetenv("CDPATH");

  fprintf(stderr, "\033[1;33m[readonly-bash] Entered read-only mode. All write operations will be denied.\033[0m\n");

  // Set PS1 directly and launch bash with --norc --noprofile to avoid
  // .bashrc writing files and overriding PS1
  setenv("PS1", "\\[\\033[1;31m\\][readonly]\\[\\033[0m\\] \\u@\\h \\w\\$ ", 1);

  // Install seccomp filter if requested (must be after privilege drop)
  if(args->seccomp) {
    // Apply resource limits before seccomp to prevent fork bombs and fd exhaustion
    struct rlimit nproc_limit = { .rlim_cur = 256, .rlim_max = 256 };
    struct rlimit nofile_limit = { .rlim_cur = 1024, .rlim_max = 1024 };
    // Limit virtual memory to 2GB to prevent OOM killer from killing production processes
    struct rlimit as_limit = { .rlim_cur = 2UL * 1024 * 1024 * 1024, .rlim_max = 2UL * 1024 * 1024 * 1024 };
    if(setrlimit(RLIMIT_NPROC, &nproc_limit)) {
      fail("setrlimit(RLIMIT_NPROC)");
    }
    if(setrlimit(RLIMIT_NOFILE, &nofile_limit)) {
      fail("setrlimit(RLIMIT_NOFILE)");
    }
    if(setrlimit(RLIMIT_AS, &as_limit)) {
      fail("setrlimit(RLIMIT_AS)");
    }

    install_seccomp_filter();
    fprintf(stderr, "\033[1;33m[readonly-bash] Seccomp filter active. Dangerous syscalls (kill, ptrace, reboot, etc.) are blocked.\033[0m\n");
  }

  // When running setuid, only allow known safe shells
  char *cmd = args->argv[0];
  if(real_uid != 0) {
    if(strcmp(cmd, "/bin/bash") != 0 &&
       strcmp(cmd, "/bin/sh") != 0 &&
       strcmp(cmd, "/usr/bin/bash") != 0 &&
       strcmp(cmd, "/usr/bin/sh") != 0) {
      fprintf(stderr, "Error: setuid mode only allows /bin/bash or /bin/sh as command.\n");
      exit(1);
    }
  }

  char *base = strrchr(cmd, '/');
  base = base ? base + 1 : cmd;
  if(strcmp(base, "bash") == 0) {
    char *new_argv[] = {cmd, "--norc", "--noprofile", "-i", NULL};
    execvp(new_argv[0], new_argv);
  } else {
    execvp(args->argv[0], args->argv);
  }
  fail("execvp");
  return -1;
}

static int child_fun(void *_arg) {
  nsroot_args *args = (nsroot_args *) _arg;
  close(args->pipe_fd[1]);

  char ch;
  if(read(args->pipe_fd[0], &ch, 1)) {
    fail("reading pipe");
  }

  char new_root_abs[PATH_MAX];

  if(realpath(args->new_root, new_root_abs) == NULL) {
    fail("resolving new root directory");
  }

  switch(args->switch_root_method) {
  case SR_CHROOT:
    errno = 0;
    if(chroot(new_root_abs)) {
      fail("chroot");
    }
    if (chdir("/")) {
      fail("chdir(\"/\") after chroot");
    }
    break;
  case SR_PIVOT_ROOT:
    ;
    char old_root_abs[PATH_MAX];
    if(args->old_root[0] != '/') {
      fail("old root should be an absolute path");
    }
    int ret = snprintf(old_root_abs, sizeof(old_root_abs), "%s%s", new_root_abs, args->old_root);
    if(ret < 0 || ret >= sizeof(old_root_abs)) {
      fail("snprintf: concatenate old root and new root paths");
    }
    errno = 0;
    if(mount(new_root_abs, new_root_abs, NULL, MS_BIND, NULL)) {
      fail("mount NEWROOT");
    }
    if(args->read_only_root) {
      errno = 0;
      if(mount("", new_root_abs, NULL, MS_BIND | MS_RDONLY | MS_REMOUNT, NULL)) {
        fail("remount NEWROOT readonly");
      }
    }
    errno = 0;
    if(pivot_root(new_root_abs, old_root_abs) != 0) {
      fail("pivot_root");
    }
    errno = 0;
    if (chdir("/")) {
      fail("chdir(\"/\") after pivot_root");
    }
    errno = 0;
    if(mount_all(args->user_bind_mounts, args->old_root, NULL)) {
      fail("bind mount user volumes");
    };
    if(!args->keep_old_root) {
      errno = 0;
      if(mount("", args->old_root, "dontcare", MS_REC | MS_PRIVATE, "")) {
        fail("create private mount over old root");
      }
      errno = 0;
      if(umount2(args->old_root, MNT_DETACH)) {
        fail("umount2(old_root)");
      }
    }
    break;
  default:
    break;
  }

  if(execvp(args->argv[0], args->argv)) {
    fail("execvp");
  }
  fail("this never happens");
  return -1;
}

int write_file(char *path, char *contents) {
  int f = open(path, O_WRONLY | O_SYNC);
  if(f == -1) return -1;
  int ret = dprintf(f, "%s", contents);
  if(ret < 0 || ret == EOF) return -1;
  return close(f);
}

void replace(char *str, char old, char new) {
  for(int i = 0; str[i] != 0; i++) {
    if(str[i] == old) {
      str[i] = new;
    }
  }
}

int run(nsroot_args *args) {
  int ret;
  char *error_msg;

  if(pipe(args->pipe_fd)) fail("creating pipe");

  pid_t child_pid = clone(child_fun, child_stack + STACK_SIZE, args->clone_flags | SIGCHLD, args);

  if(child_pid == -1) {
    fail("clone");
  }

  char path[PATH_MAX];

  if(args->uid_map != NULL) {
    ret = snprintf(path, sizeof(path), "/proc/%d/uid_map", child_pid);
    if(ret < 0 || ret > sizeof(path)) {
      error_msg = "snprintf"; goto fail;
    }
    if (write_file(path, args->uid_map)) {
      error_msg = "writing uid_map"; goto fail;
    }
  }

  if(args->gid_map != NULL) {
    ret = snprintf(path, sizeof(path), "/proc/%d/gid_map", child_pid);
    if(ret < 0 || ret > sizeof(path)) {
      error_msg = "snprintf"; goto fail;
    }
    if(write_file(path, args->gid_map)) {
      error_msg = "writing gid_map"; goto fail;
    }
  }

  close(args->pipe_fd[1]);
  return waitpid(child_pid, NULL, 0);

fail:
  kill(child_pid, SIGKILL);
  close(args->pipe_fd[1]);
  waitpid(child_pid, NULL, 0);
  fail(error_msg);
  return -1;
}

void argument_error(char *err) {
  printf("nsroot: %s See '--help' for details.\n", err);
  exit(-1);
}

int main(int argc, char *argv[], char *envp[]) {
  int flags = CLONE_NEWUSER | CLONE_NEWNS;

  nsroot_args args = {
    .clone_flags = flags,
    .argv = NULL,
    .new_root = NULL,
    .uid_map = NULL,
    .gid_map = NULL,
    .user_bind_mounts = NULL,
    .switch_root_method = SR_CHROOT,
    .old_root = "/mnt",
    .keep_old_root = false,
    .read_only_all = false,
    .seccomp = false,
    .keep_root = false,
  };

  while(1) {
    int option_index = 0;
    static struct option long_options[] = {
      {"help", no_argument, 0, 'h'},
      {"volume", required_argument, 0, 'v'},
      {"old-root", required_argument, 0, 'o'},
      {"read-only", no_argument, 0, 'r'},
      {"read-only-all", no_argument, 0, 'R'},
      {"keep-old-root", no_argument, 0, 'k'},
      {"uid-map", required_argument, 0, 'M'},
      {"gid-map", required_argument, 0, 'G'},
      {"net", no_argument, 0, 'n'},
      {"ipc", no_argument, 0, 'i'},
      {"seccomp", no_argument, 0, 's'},
      {"keep-root", no_argument, 0, 'S'}
    };

    int c = getopt_long(argc, argv, "hv:o:rRkM:G:nisS",
                        long_options, &option_index);
    if(c == -1) break;
    switch(c) {
    case 'h':
      print_usage(argc > 0 ? argv[0] : "nsroot");
      exit(1);
      break;
    case 'v':
      ;
      char *msg = "Invalid parameter to -v,--volume.";
      char *src, *dest, *opt;
      char **stringp = &optarg;
      unsigned int flags = 0;
      src = strsep(stringp, ":");
      if(src == NULL) argument_error(msg);
      dest = strsep(stringp, ":");
      if(dest == NULL) argument_error(msg);
      opt = strsep(stringp, ":");
      if(opt != NULL) {
        if(strcmp(opt, "ro") == 0) {
          flags |= MS_RDONLY;
        } else if(strcmp(opt, "rw") == 0) {
        } else {
          argument_error(msg);
        }
        if(strsep(stringp, ":") != NULL) argument_error(msg);
      }
      mount_args *m = alloca(sizeof(mount_args));
      *m = define_bind_mount(src, dest);
      m->mountflags |= flags;
      insert_mount(&args.user_bind_mounts, m);
      args.switch_root_method = SR_PIVOT_ROOT;
      break;
    case 'o':
      ;
      args.old_root = optarg;
      if(args.old_root[0] != '/') {
        argument_error("old-root must be an absolute path inside NEWROOT.");
      }
      args.switch_root_method = SR_PIVOT_ROOT;
      break;
    case 'r':
      args.read_only_root = true;
      args.switch_root_method = SR_PIVOT_ROOT;
      break;
    case 'R':
      args.read_only_all = true;
      args.switch_root_method = SR_BIND_READONLY;
      break;
    case 'k':
      args.keep_old_root = true;
      args.switch_root_method = SR_PIVOT_ROOT;
      break;
    case 'M':
      replace(optarg, ',', '\n');
      args.uid_map = optarg;
      break;
    case 'G':
      replace(optarg, ',', '\n');
      args.gid_map = optarg;
      break;
    case 'n':
      args.clone_flags |= CLONE_NEWNET;
      break;
    case 'i':
      args.clone_flags |= CLONE_NEWIPC;
      break;
    case 's':
      args.seccomp = true;
      break;
    case 'S':
      args.keep_root = true;
      break;
    }
  }

  if(optind == argc) {
    args.new_root = ".";
  } else {
    args.new_root = argv[optind];
    optind++;
  }

  char *default_argv[] = {default_shell(), "-i", NULL};

  if(optind < argc) {
    args.argv = &argv[optind];
  } else {
    args.argv = default_argv;
  }

  // SR_BIND_READONLY uses a completely different path: unshare + remount
  if(args.switch_root_method == SR_BIND_READONLY) {
    return run_readonly(&args);
  }

  // If running setuid, only allow SR_BIND_READONLY mode
  if(getuid() != geteuid()) {
    fprintf(stderr, "Error: setuid execution only supports -R (--read-only-all) mode.\n");
    exit(1);
  }

  int ret = run(&args);
  return ret;
}
