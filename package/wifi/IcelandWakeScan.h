// SPDX-License-Identifier: BSD-2-Clause-Patent
// Protected by the board's scan spin lock. No device identifiers or keys.
#pragma once
#include <stdint.h>

struct IcelandWakeScan {
    uint32_t serial, cached, wake;
    unsigned checks;
    bool asleep, hadLink, recover, active, wildcard, refreshed;
    uint32_t count, channels[64];
    enum Action { Stop, Retry, Scan, NotifyAndScan };

    uint32_t token() {
        if (!++serial) ++serial;
        return serial;
    }
    void clearScan() {
        cached = 0;
        active = wildcard = refreshed = false;
    }
    void cancelWake() {
        wake = 0;
        recover = hadLink = false;
    }
    void cancel() {
        cancelWake();
        clearScan();
    }
    void sleep(bool allowed, bool up) {
        if (asleep) return;
        cancel();
        asleep = true;
        recover = allowed;
        hadLink = up && allowed;
    }
    uint32_t resume(bool allowed) {
        if (!asleep) return 0;
        asleep = false;
        if (!allowed || !recover) return 0;
        checks = 0;
        return wake = token();
    }
    Action check(uint32_t id, bool allowed, bool idle, bool waiting) {
        if (!id || id != wake) return Stop;
        if (allowed && !asleep && !idle && waiting && ++checks < 13) return Retry;
        wake = 0;
        recover = false;
        if (!allowed || asleep || !idle) return Stop;
        return hadLink ? NotifyAndScan : Scan;
    }
    // Repeated cached requests keep the first deadline. An actual scan
    // supersedes a delayed cache reply, even if the timer is already running.
    uint32_t cache() {
        if (asleep || active || cached) return 0;
        return cached = token();
    }
    bool cachedDone(uint32_t id) {
        if (!id || id != cached) return false;
        cached = 0;
        return true;
    }
    void submitted(bool allNames, const uint32_t *mhz, uint32_t n) {
        cached = 0;
        // A merged request may replace an unscoped sweep in the module.
        // Its callback does not say which channels were actually visited.
        wildcard = !active && allNames && n <= 64;
        active = true;
        count = wildcard ? n : 0;
        for (unsigned i = 0; i < count; ++i) channels[i] = mhz[i];
    }
    bool done(bool success) {
        refreshed = success && active && !asleep;
        active = false;
        return refreshed && wildcard;
    }
    bool updated() {
        const bool notify = refreshed;
        refreshed = false;
        return notify;
    }
};
