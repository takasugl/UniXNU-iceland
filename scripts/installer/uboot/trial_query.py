# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Opt-in numeric PID 1 sysctl trace for the bounded, volatile observation build."""
import hashlib

from build_trial_log import once

PINS = {
    'kern_exec': '6a521a5e2632a2b93179739074fae78be835b2dccfe96d7c730c5cdf835fc7fa',
    'kern_newsysctl': 'fbb78dab54cd2a07a82563522972cca54db268eabcd7f4615713af300c21697e',
    'kern_synch': '015d68e07dc3975aee47b2e307d6d3a4e57541f8ab87ffc9a44034f0a1044b0a',
}


def label(name):
    """Short diagnostic label for matching known kernel names locally."""
    value = 5381
    for b in name.encode('ascii')[:48]:
        value = (value * 33 + b) & 0xffffffff
    return value


STATE = r"""
void ice_q_bind(uint64_t tid);
void ice_q_report(unsigned sample);
void ice_q_sleep(const char *msg);

static uint64_t ice_q_tid;
static unsigned ice_q_seq, ice_q_phase, ice_q_number, ice_q_leaf, ice_q_sleeps, ice_q_wait;
static unsigned ice_q_tries, ice_q_top;
#define ICE_Q_GET(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define ICE_Q_SET(x, v) __atomic_store_n(&(x), (v), __ATOMIC_RELAXED)

void ice_q_bind(uint64_t tid)
{
    __atomic_store_n(&ice_q_tid, tid, __ATOMIC_RELEASE);
}

static int ice_q_active(void)
{
    uint64_t tid = __atomic_load_n(&ice_q_tid, __ATOMIC_ACQUIRE);
    return tid && tid == thread_tid(current_thread());
}

/* Only kernel-provided labels. No user pointers, namestring, or OID arguments. */
static unsigned ice_q_label(const char *p)
{
    unsigned h = 5381;
    if (!p) return 0;
    for (unsigned i = 0; i < 48 && p[i]; ++i) h = h * 33 + (unsigned char)p[i];
    return h;
}

static void ice_q_mark(unsigned phase)
{
    ICE_Q_SET(ice_q_phase, phase);
}

static void ice_q_start(void)
{
    ICE_Q_SET(ice_q_seq, ICE_Q_GET(ice_q_seq) + 1);
    ICE_Q_SET(ice_q_top, 0);
    ICE_Q_SET(ice_q_number, 0);
    ICE_Q_SET(ice_q_leaf, 0);
    ICE_Q_SET(ice_q_wait, 0);
    ICE_Q_SET(ice_q_sleeps, 0);
    ICE_Q_SET(ice_q_tries, 0);
    ice_q_mark(1);
}

static void ice_q_oid(unsigned number, const char *label)
{
    if (!ICE_Q_GET(ice_q_top)) ICE_Q_SET(ice_q_top, ice_q_label(label));
    ICE_Q_SET(ice_q_leaf, ice_q_label(label));
    ICE_Q_SET(ice_q_number, number);
}

void ice_q_sleep(const char *msg)
{
    if (!ice_q_active()) return;
    ICE_Q_SET(ice_q_wait, ice_q_label(msg));
    ICE_Q_SET(ice_q_sleeps, ICE_Q_GET(ice_q_sleeps) + 1);
}

void ice_q_report(unsigned sample)
{
    printf("[Iceland] query=%u seq=%u phase=%u tries=%u top=%u oid=%u leaf=%u sleeps=%u wait=%u\n",
        sample, ICE_Q_GET(ice_q_seq), ICE_Q_GET(ice_q_phase), ICE_Q_GET(ice_q_tries),
        ICE_Q_GET(ice_q_top), ICE_Q_GET(ice_q_number), ICE_Q_GET(ice_q_leaf),
        ICE_Q_GET(ice_q_sleeps), ICE_Q_GET(ice_q_wait));
}
"""


def instrument(name, data):
    if type(data) is not bytes or hashlib.sha256(data).hexdigest() != PINS.get(name):
        raise ValueError('unrecognized trial query source')
    text = data.decode()
    if name == 'kern_exec':
        mark = 'static void ice_pid1_bind(thread_t t)'
        text = once(text, mark, 'extern void ice_q_bind(uint64_t);\nextern void ice_q_report(unsigned);\n' + mark)
        mark = 'if (!t || __atomic_exchange_n(&ice_bound, true, __ATOMIC_ACQ_REL)) return;'
        text = once(text, mark, mark + '\n    ice_q_bind(thread_tid(t));')
        mark = '    if (!t) return;\n    thread_basic_info_data_t info'
        return once(text, mark, mark.replace('    thread_basic', '    ice_q_report(n);\n    thread_basic')).encode()
    if name == 'kern_synch':
        mark = 'ut->uu_wmesg = wmsg ? wmsg : "unknown";'
        return once(text, mark, mark + '\n\textern void ice_q_sleep(const char *);\n'
                    '\tif (ut->syscall_code == 202) ice_q_sleep(wmsg);').encode()

    start = text.index('int\nsysctl_root(boolean_t from_kernel,')
    end = text.index('\n}', start)
    body = text[start:end]
    flag = 'int tracing = !from_kernel && !string_is_canonical && ice_q_active();'
    mark = '/* Get the read lock on the geometry */'
    body = once(body, mark, flag + '\n\tif (tracing) {\n'
                '\t\tICE_Q_SET(ice_q_tries, ICE_Q_GET(ice_q_tries) + 1);\n'
                '\t\tice_q_mark(4);\n\t}\n\t' + mark)
    mark = 'if (oid->oid_number == name[indx]) {'
    body = once(body, mark, mark + '\n\t\t\tif (tracing) ice_q_oid((unsigned)oid->oid_number, oid->oid_name);')
    for step, mark in (
            (5, 'it = sysctl_oid_iterator_begin(&sysctl__children);'),
            (6, 'oid_handler = oid->oid_handler;'),
            (7, 'int state = native_owner_rosv_state;'),
            (8, 'error = mac_system_check_sysctlbyname('),
            (9, 'lck_mtx_lock(&sysctl_unlocked_node_lock);'),
            (10, 'i = oid_handler(oid, name + indx,'),
            (11, 'i = oid_handler(oid, oid->oid_arg1,'),
            (12, 'error = i;')):
        indent = body[:body.index(mark)].rsplit('\n', 1)[-1]
        if indent.strip():
            raise ValueError('unexpected inline statement')
        body = once(body, mark, f'if (tracing) ice_q_mark({step});\n' + indent + mark)
    text = text[:start] + STATE + body + text[end:]
    for step, mark in ((1, 'error = copyin(uap->name, &name[0], uap->namelen * sizeof(int));'),
                       (2, 'AUDIT_ARG(ctlname, name, uap->namelen);'),
                       (3, 'error = userland_sysctl(FALSE,'),
                       (13, 'kfree_data(namestring, namestringlen);')):
        hook = 'ice_q_start()' if step == 1 else f'ice_q_mark({step})'
        text = once(text, '\t' + mark.strip(), '\tif (ice_q_active()) ' + hook + ';\n\t' + mark.strip())
    return text.encode()
