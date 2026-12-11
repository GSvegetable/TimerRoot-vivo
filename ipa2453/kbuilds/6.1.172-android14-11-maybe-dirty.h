/* 6.1.172-android14-11-maybe-dirty
 * vivo iQOO Pad 2 (iPA2453 / DPD2345), Android 16, OriginOS
 * Constants resolved from the running kernel: /sys/kernel/btf/vmlinux
 * (struct cred 0xb0, struct task_struct 0x1500, cred@0x838, real_cred@0x830)
 * plus the device kallsyms and a live /proc/slabinfo measurement.
 * v44: panic_on_warn was 0x...a1fac0 - 12 bytes short.  The device
 * vmlinux symbol map has arch_task_struct_size@0x...a1fac08,
 * panic_on_warn@0x...a1fac0c, warn_limit@0x...a1fac10.  The short
 * address made the v42/v43 plant zero the second function pointer
 * of kvm_preempt_ops (0x...a1fabf8) and the next context switch
 * jumped to NULL. */
static const struct kbuild kbuild_6_1_172_android14_11_maybe_dirty = {
    "6.1.172-android14-11-maybe-dirty",
    0xffffffc0081a2f44ULL, 0x1a2f44ULL, 0xada88ULL,
    0xffffffc00a58c468ULL, 0xffffffc00a1fac0cULL,
    0xffffffc00a221088ULL, 0xffffffc00a220df0ULL,
    0xffffffc00a222938ULL, 0xffffffc00a2223a8ULL,
    0x838ULL, 0xb0ULL, 0xc0ULL, 0x108ULL, 0x1500ULL, 0x1900ULL, 0x4U, 0x0U, 0xb8U,
};
