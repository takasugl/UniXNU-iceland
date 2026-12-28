# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Bounded wait classification inside the observed PID 1 ignition query only."""
import hashlib

from build_trial_log import once

PINS = {
    'sched_prim': 'f994d2df5064bdd62a4df48c3c4a6890ea60da0ff9672c1cefe87ee293a11fc9',
    'kern_newsysctl': '7a8c3b66f35fba76b5e99ae727af794633a7cf31a7dd29d28ffb6bdd41800a03',
}


def tag(delta):
    """Compare to static call sites locally. Multiple matches are ambiguous."""
    return 1 + (((delta * 2654435761) & 0xffffffff) >> 10)


HOOK = r'''
uint64_t ice_block_tid;
static unsigned ice_block_tags[12], ice_block_count;

void ice_block_report(unsigned sample);
void ice_block_report(unsigned sample)
{
#define ICE_READ(i) __atomic_load_n(&ice_block_tags[i], __ATOMIC_RELAXED)
    printf("[Iceland] sample=%u blocks=%u tags=%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u\n",
        sample, __atomic_load_n(&ice_block_count, __ATOMIC_ACQUIRE),
        ICE_READ(0), ICE_READ(1), ICE_READ(2), ICE_READ(3), ICE_READ(4), ICE_READ(5),
        ICE_READ(6), ICE_READ(7), ICE_READ(8), ICE_READ(9), ICE_READ(10), ICE_READ(11));
#undef ICE_READ
}

/* No allocation, output, stack retention, user tracing, or lock acquisition
 * at scheduling time. Limit sampling even if the caller is polling. */
static __attribute__((noinline)) void ice_block_note(thread_t self)
{
    uint64_t tid = __atomic_load_n(&ice_block_tid, __ATOMIC_RELAXED);
    if (!tid || self->thread_id != tid ||
        (self->state & (TH_WAIT | TH_UNINT)) != (TH_WAIT | TH_UNINT)) return;
    unsigned count = __atomic_load_n(&ice_block_count, __ATOMIC_RELAXED);
    if (count >= 65536) return;
    if (count < 64 || !(count & 127)) {
        uintptr_t frames[12];
        unsigned n = backtrace(frames, 12, NULL, NULL);
        for (unsigned i=0; i<12; ++i) {
            unsigned label = 0;
            if (i < n) {
                uint32_t delta = (uint32_t)(frames[i] - (uintptr_t)&ice_block_tid);
                label = 1 + ((delta * 2654435761u) >> 10);
            }
            __atomic_store_n(&ice_block_tags[i], label, __ATOMIC_RELAXED);
        }
    }
    __atomic_store_n(&ice_block_count, count + 1, __ATOMIC_RELEASE);
}
'''


def instrument(name, data):
    if type(data) is not bytes or hashlib.sha256(data).hexdigest() != PINS.get(name):
        raise ValueError('unexpected wait observation input')
    text = data.decode()
    if name == 'sched_prim':
        mark = '__mockable wait_result_t\nthread_block_reason('
        text = once(text, mark, HOOK + '\n' + mark)
        mark = '\tself->continuation = continuation;\n\tself->parameter = parameter;\n\n\tif (self->state & ~(TH_RUN | TH_IDLE)) {'
        return once(text, mark, '\tif (__atomic_load_n(&ice_block_tid, __ATOMIC_RELAXED)) ice_block_note(self);\n' + mark).encode()
    mark = 'void ice_q_bind(uint64_t tid);'
    text = once(text, mark, 'extern uint64_t ice_block_tid;\nextern void ice_block_report(unsigned);\n' + mark)
    mark = 'void ice_q_report(unsigned sample)\n{'
    text = once(text, mark, mark + '\n    ice_block_report(sample);')
    mark = 'i = oid_handler(oid, oid->oid_arg1, oid->oid_arg2, req);'
    return once(text, mark, '''bool observe = tracing && ICE_Q_GET(ice_q_top) == 3950255549u &&
		    oid->oid_number == 100 && !strcmp(oid->oid_name, "ignition_blob");
		if (observe) ICE_Q_SET(ice_block_tid, ICE_Q_GET(ice_q_tid));
		''' + mark + '''
		if (observe) ICE_Q_SET(ice_block_tid, 0);''').encode()
