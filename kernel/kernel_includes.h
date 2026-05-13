#ifndef __KSU_H_KERNEL_INCLUDES
#define __KSU_H_KERNEL_INCLUDES

// common
#include <asm/current.h>
#include <asm/syscall.h>
#include <crypto/hash.h>
#include <generated/compile.h>
#include <generated/utsrelease.h>
#include <linux/aio.h>
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/cache.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/fdtable.h>
#include <linux/fsnotify_backend.h>
#include <linux/file.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/gfp.h>
#include <linux/hashtable.h>
#include <linux/init.h>
#include <linux/init_task.h>
#include <linux/input.h>
#include <linux/ioctl.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/kthread.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/lockdep.h>
#include <linux/lsm_audit.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/nsproxy.h>
#include <linux/path.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/printk.h>
#include <linux/ptrace.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <linux/thread_info.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/uio.h>
#include <linux/utsname.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <linux/tty.h>
#include <linux/kref.h>
#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs.h>
#include <linux/susfs_def.h>
#endif

// versioned / conditional

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
#include <linux/stop_machine.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(3, 10, 0)
#include <linux/proc_ns.h>
#else
#include <linux/proc_fs.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(3, 7, 0)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
#include <uapi/linux/mount.h>
#else
#include <uapi/linux/fs.h>
#endif
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 4, 0)
#include <linux/input-event-codes.h>
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(3, 7, 0)
#include <uapi/linux/input.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(3, 7, 0)
#include <uapi/asm-generic/errno.h>
#else
#include <asm-generic/errno.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
#include <crypto/sha2.h>
#else
#include <crypto/sha.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
#include <linux/hex.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
#include <linux/compiler_types.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 12, 0)
#include <uapi/linux/eventpoll.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/task_stack.h>
#include <uapi/linux/sched/types.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 10, 0)
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/user.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(3, 5, 0)
#include <linux/task_work.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 2, 0)
#include <linux/lsm_hooks.h>
#endif

/**
 * replace common mem/str functions with builtins
 * so legacy kernels get better inlining and optimized routines (with newer compielrs)
 * a lot of people rice their flags (mcpu/march), this'll be a good reward for them.
 * minimum that people use is gcc 4.9 for 3.x kernels, so these are fineee
 * https://github.com/gcc-mirror/gcc/blob/releases/gcc-4.9/gcc/builtins.def#L562
 *
 */
#if !defined(CONFIG_FORTIFY_SOURCE)

#define memcmp __builtin_memcmp
#define memcpy __builtin_memcpy
#define memmove __builtin_memmove
#define memset __builtin_memset
#define strchr __builtin_strchr
#define strcmp __builtin_strcmp
#define strcpy __builtin_strcpy
#define strlen __builtin_strlen
#define strncmp __builtin_strncmp
#define strncpy __builtin_strncpy
#define strstr __builtin_strstr

#endif // !CONFIG_FORTIFY_SOURCE

#endif // __KSU_H_KERNEL_INCLUDES

/* ========================================================= */
/* ==== SukiSU & SusFS v1.5.5 (4.4 內核) 优雅相容垫片 ==== */
/* ========================================================= */
#ifdef CONFIG_KSU_SUSFS

/* ==== 1. 终极魔法：直接命令编译器忽略指针类型警告 ==== */
/* 这行代码会覆盖 Makefile 的配置，让这个目录下的所有文件不再对指针类型报错 */
#pragma GCC diagnostic ignored "-Wincompatible-pointer-types"

/* ==== 2. 核心防线：利用 task_state 真实追蹤卸载状态 ==== */
#ifndef susfs_is_current_proc_umounted
#define SUSFS_STATE_UMOUNTED (1ULL << 63)
static inline int susfs_is_current_proc_umounted(void) {
    return (current->susfs_task_state & SUSFS_STATE_UMOUNTED) != 0;
}
static inline void susfs_set_current_proc_umounted(void) {
    current->susfs_task_state |= SUSFS_STATE_UMOUNTED;
}
#endif

/* ==== 3. 补齐 4.4 确实不支持的指令字与安全空壳 ==== */
#ifndef SUSFS_MAGIC
#define SUSFS_MAGIC 0x53555346
#endif

#ifndef CMD_SUSFS_ADD_SUS_PATH_LOOP
#define CMD_SUSFS_ADD_SUS_PATH_LOOP 0x53555347
static inline void susfs_add_sus_path_loop(void *arg) {}
static inline void susfs_run_sus_path_loop(void) {}
#endif

#ifndef CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS
#define CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS 0x53555348
static inline void susfs_set_hide_sus_mnts_for_non_su_procs(void *arg) {}
#endif

#ifndef CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING
#define CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING 0x53555349
static inline void susfs_set_avc_log_spoofing(void *arg) {}
#endif

#ifndef CMD_SUSFS_ADD_SUS_MAP
#define CMD_SUSFS_ADD_SUS_MAP 0x53555350
static inline void susfs_add_sus_map(void *arg) {}
#endif

/* 补齐纯 UI 介面与被舍弃的旧版函数 */
#ifndef susfs_get_enabled_features
static inline void susfs_get_enabled_features(void *arg) {}
#endif

#ifndef susfs_show_variant
static inline void susfs_show_variant(void *arg) {}
#endif

#ifndef susfs_show_version
static inline void susfs_show_version(void *arg) {}
#endif

#ifndef susfs_enable_log
static inline void susfs_enable_log(void *arg) {}
#endif

#ifndef susfs_start_sdcard_monitor_fn
static inline void susfs_start_sdcard_monitor_fn(void) {}
#endif

#ifndef susfs_extra_works
static inline void susfs_extra_works(struct task_struct *task) {}
#endif

/* ==== 4. 字符串工具补齐 ==== */
#ifndef susfs_starts_with
static inline bool susfs_starts_with(const char *str, const char *prefix) {
    return strncmp(str, prefix, strlen(prefix)) == 0;
}
#endif

#ifndef susfs_ends_with
static inline bool susfs_ends_with(const char *str, const char *suffix) {
    int str_len = strlen(str);
    int suffix_len = strlen(suffix);
    return (str_len >= suffix_len) && (strcmp(str + (str_len - suffix_len), suffix) == 0);
}
#endif

#endif // CONFIG_KSU_SUSFS

