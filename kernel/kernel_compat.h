#ifndef __KSU_H_KERNEL_COMPAT
#define __KSU_H_KERNEL_COMPAT

#include <linux/fs.h>
#include <linux/sched/task.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 7, 0)
#ifndef TWA_RESUME
#define TWA_RESUME 1
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#ifndef copy_from_user_nofault
#define copy_from_user_nofault(dst, src, size) \
    probe_user_read((dst), (src), (size))
#endif
#ifndef copy_to_user_nofault
#define copy_to_user_nofault(dst, src, size) \
    probe_user_write((dst), (src), (size))
#endif
#ifndef strncpy_from_user_nofault
#define strncpy_from_user_nofault(dst, src, count) \
    strncpy_from_unsafe_user((dst), (src), (count))
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0)
#ifndef close_fd
#define close_fd(fd) ksys_close(fd)
#endif
#endif

/*
 * ksu_copy_from_user_retry
 * try nofault copy first, if it fails, try with plain
 * paramters are the same as copy_from_user
 * 0 = success
 */
static long ksu_copy_from_user_retry(void *to, const void __user *from,
                                     unsigned long count)
{
    long ret = copy_from_user_nofault(to, from, count);
    if (likely(!ret))
        return ret;

    // we faulted! fallback to slow path
    return copy_from_user(to, from, count);
}

#endif
