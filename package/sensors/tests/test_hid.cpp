// SPDX-License-Identifier: BSD-2-Clause-Patent
// Synthetic mailbox and event tests. No IOHIDFamily headers or hardware needed.
#include "../IcelandAlsHid.h"
#include <assert.h>
#include <string.h>

using namespace IcelandAls;

static void testRegistrationAndConversion() {
    Mailbox m;
    Filter f;
    assert(!m.read().online() && !m.read().valid());
    assert(!m.sample(64000));
    m.reset(true);
    assert(m.read().online() && !m.read().valid());
    assert(!f.due(m.read(), 0, kDefaultIntervalUs));
    assert(!m.sample(UINT32_MAX) && !m.sample(kMaxMilliLux + 1));
    assert(!m.read().valid());
    assert(m.sample(0) && m.read().valid() && m.read().lux() == 0);
    assert(f.due(m.read(), 0, kDefaultIntervalUs));
    assert(m.sample(499) && m.read().lux() == 0);
    assert(m.sample(500) && m.read().lux() == 1);
    assert(m.sample(64000) && m.read().lux() == 64);
    assert(m.sample(64499) && m.read().lux() == 64);
    assert(m.sample(64500) && m.read().lux() == 65);
    assert(m.sample(kMaxMilliLux) && m.read().lux() == 100000);
    assert(!m.sample(UINT32_MAX) && m.read().lux() == 100000);
}

static void testIntervals() {
    assert(intervalUs(0) == 250000);
    assert(intervalUs(1) == 50000);
    assert(intervalUs(125500) == 125500);
    assert(intervalUs(UINT32_MAX) == 5000000);
    Mailbox m;
    Filter f;
    m.reset(true);
    assert(m.sample(64000));
    const Reading r = m.read();
    f.sent(r, 100);
    assert(!f.due(r, 100, kDefaultIntervalUs));
    assert(!f.due(r, 250099, kDefaultIntervalUs));
    assert(f.due(r, 250100, kDefaultIntervalUs));
    assert(!f.due(r, 125599, intervalUs(125500)));
    assert(f.due(r, 125600, intervalUs(125500)));
    assert(f.due(r, 99, kDefaultIntervalUs));
    assert(m.sample(64499) && !f.due(m.read(), 101, kDefaultIntervalUs));
    assert(m.sample(64500) && f.due(m.read(), 102, kDefaultIntervalUs));
    // If event allocation failed, the retry is still due.
    assert(f.due(m.read(), 103, kDefaultIntervalUs));
}

static void testReconnect() {
    Mailbox m;
    Filter f;
    m.reset(true);
    for (uint32_t i = 0; i < 1000; ++i) assert(m.sample(i * 1000));
    const Reading previous = m.read();
    assert(previous.lux() == 999);
    f.sent(previous, 1);
    m.reset(false);
    assert(!m.read().online() && !m.read().valid() && !m.sample(1234));
    assert(!f.due(m.read(), 10000000, kDefaultIntervalUs));
    m.reset(true);
    assert(m.read().session() != previous.session());
    assert(!m.read().valid());
    assert(m.sample(999000) && f.due(m.read(), 2, kDefaultIntervalUs));
    // A reconnect without a separate disconnect signal must also clear data.
    f.sent(m.read(), 2);
    m.reset(true);
    assert(!m.read().valid());
    assert(m.sample(999000) && f.due(m.read(), 3, kDefaultIntervalUs));
}

static void testDisplayPairing() {
    // Two synthetic seeds, compared to the display EDID algorithm.
    char id[37];
    containerID(0, id);
    assert(!strcmp(id, "2FF8CF9B-F12E-5990-8E08-C41910E3203D"));
    containerID(0x0123456789abcdefULL, id);
    assert(!strcmp(id, "5FD4E93C-DF05-537D-9E08-44E95FB34827"));
}

int main() {
    testRegistrationAndConversion();
    testIntervals();
    testReconnect();
    testDisplayPairing();
    return 0;
}
