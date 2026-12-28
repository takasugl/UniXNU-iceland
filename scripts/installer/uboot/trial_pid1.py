# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Opt-in lifetime-safe PID 1 thread samples for the bounded RAM diagnostic."""
import hashlib
from build_trial_log import once

SOURCE = 'fcdf10dcb113f05d6c4fb7849dc7f0cc8940861d89368106e96da20b50a680e3'

STATE = r"""
/* Take references while the exec path still owns the new thread. No
 * iteration of other tasks and no dereference of wait strings or arguments. */
static thread_t ice_initial[3];
static bool ice_bound, ice_sampled[3];

static void ice_pid1_bind(thread_t t)
{
    if (!t || __atomic_exchange_n(&ice_bound, true, __ATOMIC_ACQ_REL)) return;
    for (unsigned i = 0; i < 3; ++i) {
        thread_reference(t);
        __atomic_store_n(&ice_initial[i], t, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&ice_sampled[i], __ATOMIC_SEQ_CST) &&
            __atomic_exchange_n(&ice_initial[i], NULL, __ATOMIC_SEQ_CST)) thread_deallocate(t);
    }
}

static __attribute__((noinline)) void ice_pid1_observe(unsigned n)
{
    unsigned index = n == 5 ? 0 : n == 30 ? 1 : 2;
    __atomic_store_n(&ice_sampled[index], true, __ATOMIC_SEQ_CST);
    thread_t t = __atomic_exchange_n(&ice_initial[index], NULL, __ATOMIC_SEQ_CST);
    if (!t) return;
    thread_basic_info_data_t info = {0};
    mach_msg_type_number_t size = THREAD_BASIC_INFO_COUNT;
    if (thread_info(t, THREAD_BASIC_INFO, (thread_info_t)&info, &size) == KERN_SUCCESS &&
        size == THREAD_BASIC_INFO_COUNT) {
        struct uthread *u = get_bsdthread_info(t);
        unsigned code = u ? __atomic_load_n(&u->syscall_code, __ATOMIC_RELAXED) : 0;
        printf("[Iceland] pid1=%u state=%d hint=%u call=%u user=%d.%06d kernel=%d.%06d\n",
            n, info.run_state, thread_get_block_hint(t), code,
            info.user_time.seconds, info.user_time.microseconds,
            info.system_time.seconds, info.system_time.microseconds);
    }
    thread_deallocate(t);
}
"""


def transform(data):
    if type(data) is not bytes or hashlib.sha256(data).hexdigest() != SOURCE:
        raise ValueError('unexpected PID 1 observation profile')
    text = data.decode()
    marker = 'static void ice_post_sample('
    text = once(text, marker, STATE + '\n' + marker)
    marker = '    if (n == 5) iceland_trial_stage(46);'
    text = once(text, marker, '    ice_pid1_observe(n);\n' + marker)
    marker = '/* wake up the new exec thread */'
    return once(text, marker, '''if (!error && exec_done && proc_getpid(p) == 1)
				ice_pid1_bind(imgp->ip_new_thread);
			''' + marker).encode()
