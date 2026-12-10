# TimerRoot-vivo
TimerRoot CVE-2026-98260 payload for vivo iQOO Pad 2 (iPA2453/DPD2345, kernel 6.1.172-android14-11)

## iPA2453 (vivo iQOO Pad 2 / DPD2345) - handover

Latest state, verified kernel facts, failure history and the ranked next steps
are in **[HANDOFF-iPA2453.md](HANDOFF-iPA2453.md)** (also at ipa2453/HANDOFF-iPA2453.md).

Device-confirmed values: task_struct kmem request = 0x1500, dup_task_struct call site =
0xffffffc0080ada88 (+ KASLR slide), task_struct.real_cred = 0x830, task_struct.cred = 0x838.
Latest build: ipa2453/timer_vivo36 (md5 e4e93c8e3a240e905f61b8b0a1a45ccc),
profile ipa2453/timer.conf (md5 2a3a6eccd65c9e8fd07179f14d049ff4).
