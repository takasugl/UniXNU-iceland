# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Bounded observation after verified RAM-only mounts. Never for installed kernels."""
import hashlib

from build_trial_log import once

SOURCE = '05eb63bc84fae919ac0dd30820c3e43ea6a6920b1ee842e8ca98d901a3a1f029'

MONITOR = r"""
extern void iceland_trial_post_reset(void);
static unsigned ice_phase_pid1, ice_images, ice_seen, ice_exec_error;

static void ice_post_phase(unsigned n)
{
    __atomic_store_n(&ice_phase_pid1, n, __ATOMIC_RELEASE);
}

/* Count image activations, not running processes. Never emit names or arguments. */
static void ice_post_image(const char *name)
{
    unsigned bit = !strcmp(name, "launchd") ? 1 : !strcmp(name, "logd") ? 2 :
        !strcmp(name, "WindowServer") ? 4 : !strcmp(name, "loginwindow") ? 8 :
        !strcmp(name, "Finder") ? 16 : !strcmp(name, "configd") ? 32 : 0;
    if (bit) __atomic_fetch_or(&ice_seen, bit, __ATOMIC_RELAXED);
    __atomic_fetch_add(&ice_images, 1, __ATOMIC_RELAXED);
}

static void ice_post_sample(thread_call_param_t arg, thread_call_param_t unused)
{
    (void)unused;
    unsigned n = (unsigned)(uintptr_t)arg;
    printf("[Iceland] post=%u phase=%u errno=%u images=%u mask=%u\n", n,
        __atomic_load_n(&ice_phase_pid1, __ATOMIC_ACQUIRE),
        __atomic_load_n(&ice_exec_error, __ATOMIC_RELAXED),
        __atomic_load_n(&ice_images, __ATOMIC_RELAXED),
        __atomic_load_n(&ice_seen, __ATOMIC_RELAXED));
    if (n == 5) iceland_trial_stage(46);
    if (n == 30) iceland_trial_stage(47);
    if (n == 90) iceland_trial_stage(48);
}

static void ice_post_end(thread_call_param_t arg, thread_call_param_t unused)
{
    (void)arg;
    (void)unused;
    iceland_trial_post_reset();
}

/* Four one-shot calls live until reset. Arm reset independently of logging.
 * There is one caller, PID 1, after the mount timer has been drained. */
static __attribute__((noinline)) int
ice_post_begin(void)
{
    static const unsigned intervals[] = {100, 5, 30, 90};
    for (unsigned i = 0; i < 4; i++) {
        unsigned n = intervals[i];
        thread_call_t call = thread_call_allocate_with_options(i ? ice_post_sample : ice_post_end,
            (void *)(uintptr_t)n, THREAD_CALL_PRIORITY_KERNEL, THREAD_CALL_OPTIONS_ONCE);
        if (!call) return 0;
        uint64_t deadline = 0;
        clock_interval_to_deadline(n, NSEC_PER_SEC, &deadline);
        if (thread_call_enter_delayed(call, deadline)) return 0;
    }
    return 1;
}
"""


def transform(data):
    if type(data) is not bytes or hashlib.sha256(data).hexdigest() != SOURCE:
        raise ValueError('unexpected post-mount diagnostic input')
    text = data.decode()
    marker = 'void\nset_proc_name(struct image_params *imgp, proc_t p)'
    text = once(text, marker, '#include <kern/thread_call.h>\n' + MONITOR + '\n' + marker)
    marker = 'p->p_comm[buflen] = \'\\0\';'
    text = once(text, marker, marker + '\n\tice_post_image(p->p_comm);')
    text = once(text, '\ticeland_trial_stage(15);',
                '\tif (!ice_post_begin()) panic("RAM observation timer unavailable");\n'
                '\tprintf("[Iceland] RAM diagnostic resets in 100 seconds\\n");\n'
                '\ticeland_trial_stage(15);')
    marker = '#endif /* CONFIG_MEMORYSTATUS */\n\n#if (DEBUG || DEVELOPMENT) && defined(XNU_NATIVE_AIR_INIT)'
    text = once(text, marker, marker.replace('\n\n', '\n\tice_post_phase(1);\n\n'))
    return once(text, 'return execve(p, &init_exec_args, retval);', r'''ice_post_phase(2);
	error = execve(p, &init_exec_args, retval);
	__atomic_store_n(&ice_exec_error, (unsigned)error, __ATOMIC_RELAXED);
	ice_post_phase(error ? 3 : 4);
	printf("[Iceland] init exec returned %d\n", error);
	return error;''').encode()
