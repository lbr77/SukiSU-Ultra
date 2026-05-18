#include <linux/version.h>
#include <linux/fs.h>
#include <linux/nsproxy.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/syscalls.h>
#include <linux/thread_info.h>
#include <linux/uaccess.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <asm/unistd.h>
#include "klog.h" // IWYU pragma: keep
#include "seccomp_cache.h"

// Android backport this feature in 5.10.2
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 2)
struct action_cache {
    DECLARE_BITMAP(allow_native, SECCOMP_ARCH_NATIVE_NR);
#ifdef SECCOMP_ARCH_COMPAT
    DECLARE_BITMAP(allow_compat, SECCOMP_ARCH_COMPAT_NR);
#endif
};

struct seccomp_filter {
    refcount_t refs;
    refcount_t users;
    bool log;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
    bool wait_killable_recv;
#endif
    struct action_cache cache;
    struct seccomp_filter *prev;
    struct bpf_prog *prog;
    struct notification *notif;
    struct mutex notify_lock;
    wait_queue_head_t wqh;
};

void ksu_seccomp_clear_cache(struct seccomp_filter *filter, int nr)
{
    if (!filter) {
        return;
    }

    if (nr >= 0 && nr < SECCOMP_ARCH_NATIVE_NR) {
        clear_bit(nr, filter->cache.allow_native);
    }

#ifdef SECCOMP_ARCH_COMPAT
    if (nr >= 0 && nr < SECCOMP_ARCH_COMPAT_NR) {
        clear_bit(nr, filter->cache.allow_compat);
    }
#endif
}

void ksu_seccomp_allow_cache(struct seccomp_filter *filter, int nr)
{
    if (!filter) {
        return;
    }

    if (nr >= 0 && nr < SECCOMP_ARCH_NATIVE_NR) {
        set_bit(nr, filter->cache.allow_native);
    }

#ifdef SECCOMP_ARCH_COMPAT
    if (nr >= 0 && nr < SECCOMP_ARCH_COMPAT_NR) {
        set_bit(nr, filter->cache.allow_compat);
    }
#endif
}

#endif

void ksu_allow_current_reboot_supercall(void)
{
    if (current->seccomp.mode != SECCOMP_MODE_FILTER ||
        !current->seccomp.filter)
        return;

    spin_lock_irq(&current->sighand->siglock);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 2)
    ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
#else
    /*
     * AGNi 5.4 lacks seccomp action_cache. The reboot supercall reaches
     * the kprobe only after seccomp accepts the syscall, so the manager
     * process needs its filter removed before issuing the supercall.
     */
    clear_thread_flag(TIF_SECCOMP);
    put_seccomp_filter(current);
    current->seccomp.mode = SECCOMP_MODE_DISABLED;
    current->seccomp.filter = NULL;
#endif
    spin_unlock_irq(&current->sighand->siglock);
}
