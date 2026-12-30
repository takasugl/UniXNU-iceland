// SPDX-License-Identifier: BSD-2-Clause-Patent
// Copyright (c) 2026, UniXNU contributors. All rights reserved.
// Derived from UniXNU-sheng's ShengAlsHidService.cpp. See IcelandAlsHid.h
// for the full notice and terms. No display or backlight registers are touched.
#include <IOKit/hid/IOHIDEventService.h>
#include <IOKit/hid/IOHIDEvent.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOWorkLoop.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <mach/kmod.h>
#include <mach/mach_time.h>
#include <string.h>
#include "IcelandAlsHid.h"

extern kmod_info_t g_kernel_kmod_info;
extern "C" void iceland_als_hid_static_init(void) __asm__("__GLOBAL__sub_I_IcelandAlsHid.cpp");
extern "C" void iceland_power_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

namespace {
IcelandAls::Mailbox mailbox;
uint32_t pending = 0;

// Called from the shared ADSP worker. Don't take an IOKit lock, allocate,
// or wait for the service to start. Bursts coalesce to the latest sample.
void scheduleReport() {
    if (!__atomic_exchange_n(&pending, 1u, __ATOMIC_RELEASE))
        thread_wakeup((event_t)&pending);
}

void waitForReport() {
    while (!__atomic_exchange_n(&pending, 0u, __ATOMIC_ACQ_REL)) {
        assert_wait((event_t)&pending, THREAD_UNINT);
        if (__atomic_load_n(&pending, __ATOMIC_ACQUIRE))
            clear_wait(current_thread(), THREAD_AWAKENED);
        else
            thread_block(THREAD_CONTINUE_NULL);
    }
}

IOHIDEvent *makeEvent(IcelandAls::Reading sample) {
    if (!sample.valid()) return nullptr;
    return IOHIDEvent::ambientLightSensorEvent(mach_absolute_time(), sample.lux(), 0u, 0u, 0u, 0u, 0u);
}
}  // namespace

class IcelandAlsHid : public IOHIDEventService {
    OSDeclareDefaultStructors(IcelandAlsHid)

    IOWorkLoop *loop = nullptr;
    OSString *transport = nullptr;
    OSString *manufacturer = nullptr;
    OSString *product = nullptr;
    IcelandAls::Filter filter{};
    uint32_t interval = IcelandAls::kDefaultIntervalUs;

    void publishDisplayID() {
        uint64_t seed = 0;
        if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {
            OSData *id = OSDynamicCast(OSData, chosen->getProperty("unique-chip-id"));
            if (id && id->getLength() >= sizeof(seed))
                memcpy(&seed, id->getBytesNoCopy(), sizeof(seed));
            chosen->release();
        }
        char uuid[37];
        IcelandAls::containerID(seed, uuid);
        setProperty("kUSBContainerID", uuid);
    }

    static IOReturn publish(OSObject *owner, void *, void *, void *, void *) {
        auto *self = static_cast<IcelandAlsHid *>(owner);
        if (self->isInactive()) return kIOReturnOffline;
        const auto reading = mailbox.read();
        if (!reading.valid()) {
            self->removeProperty("CurrentLux");
            self->filter = {};
            return kIOReturnSuccess;
        }
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
        const uint64_t us = ns / 1000u;
        if (!self->filter.due(reading, us, self->getReportInterval()))
            return kIOReturnSuccess;
        IOHIDEvent *event = makeEvent(reading);
        if (!event) return kIOReturnNoMemory;
        // Event allocation can sleep. A disconnect may have raced with it.
        if (reading.bits == mailbox.read().bits && !self->isInactive()) {
            self->setProperty("CurrentLux", static_cast<unsigned long long>(reading.lux()), 32);
            if (reading.bits == mailbox.read().bits) {
                self->dispatchEvent(event, 0u);
                self->filter.sent(reading, us);
            } else {
                self->removeProperty("CurrentLux");
                self->filter = {};
            }
        }
        event->release();
        return kIOReturnSuccess;
    }

public:
    IOWorkLoop *getWorkLoop() const override { return loop; }

    bool handleStart(IOService *provider) override {
        if (!IOHIDEventService::handleStart(provider)) return false;
        loop = IOWorkLoop::workLoop();
        transport = OSString::withCString("ADSP");
        manufacturer = OSString::withCString("OnePlus");
        product = OSString::withCString("als");
        if (!loop || !transport || !manufacturer || !product) return false;
        setProperty("Built-In", true);
        setProperty("HIDServiceSupport", true);
        setProperty("Orientation", 1ULL, 32);
        setProperty("Placement", 1ULL, 32);
        setProperty("ALSSensorType", 0ULL, 32);
        publishDisplayID();
        return mailbox.read().valid();
    }

    void free() override {
        OSSafeReleaseNULL(product);
        OSSafeReleaseNULL(manufacturer);
        OSSafeReleaseNULL(transport);
        OSSafeReleaseNULL(loop);
        IOHIDEventService::free();
    }

    OSString *getTransport() override { return transport; }
    OSString *getManufacturer() override { return manufacturer; }
    OSString *getProduct() override { return product; }
    UInt32 getLocationID() override { return 5u; }
    UInt32 getVendorID() override { return 0u; }
    UInt32 getProductID() override { return 0u; }
    UInt32 getPrimaryUsagePage() override { return 0xff00u; }
    UInt32 getPrimaryUsage() override { return 4u; }
    UInt32 getReportInterval() override { return __atomic_load_n(&interval, __ATOMIC_RELAXED); }

    IOReturn setSystemProperties(OSDictionary *properties) override {
        if (properties) {
            if (auto *ri = OSDynamicCast(OSNumber, properties->getObject("ReportInterval"))) {
                const uint32_t us = IcelandAls::intervalUs(ri->unsigned32BitValue());
                __atomic_store_n(&interval, us, __ATOMIC_RELAXED);
                setProperty("ReportInterval", static_cast<unsigned long long>(us), 32);
            }
        }
        return IOHIDEventService::setSystemProperties(properties);
    }

    IOHIDEvent *copyEvent(IOHIDEventType type, IOHIDEvent *, IOOptionBits) override {
        if (type != kIOHIDEventTypeAmbientLightSensor || isInactive()) return nullptr;
        const auto reading = mailbox.read();
        IOHIDEvent *event = makeEvent(reading);
        if (reading.session() != mailbox.read().session()) OSSafeReleaseNULL(event);
        return event;
    }

    IOHIDEvent *copyMatchingEvent(OSDictionary *matching) override {
        if (matching) {
            if (auto *type = OSDynamicCast(OSNumber, matching->getObject("EventType")))
                if (type->unsigned32BitValue() != kIOHIDEventTypeAmbientLightSensor) return nullptr;
        }
        return copyEvent(kIOHIDEventTypeAmbientLightSensor, nullptr, 0u);
    }

    void flush() { loop->runAction(&IcelandAlsHid::publish, this); }
};

OSDefineMetaClassAndStructors(IcelandAlsHid, IOHIDEventService)

namespace {
// Register the class exactly once, after IOHIDFamily has been loaded.
// The pinned 26C5035r superclass is 200 bytes. Refuse other layouts.
bool registerClass() {
    const OSSymbol *name = OSSymbol::withCString("IOHIDEventService");
    const auto *meta = name ? OSMetaClass::copyMetaClassWithName(name) : nullptr;
    OSSafeReleaseNULL(name);
    if (!meta) return false;
    bool registered = false;
    if (meta->getClassSize() == 200u) {
        if (void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name)) {
            iceland_als_hid_static_init();
            registered = OSMetaClass::postModLoad(handle) == 0;
        }
    }
    meta->releaseMetaClass();
    return registered;
}

IOService *waitForResource() {
    OSDictionary *match = IOService::serviceMatching("IOHIDResource");
    // waitForMatchingService borrows match and returns a retained provider.
    IOService *resource = match ? IOService::waitForMatchingService(match, 5000000000ULL) : nullptr;
    OSSafeReleaseNULL(match);
    return resource;
}

IcelandAlsHid *startSensor(IOService *resource) {
    IcelandAlsHid *service = new IcelandAlsHid;
    const bool attached = service && service->metaCast("IOHIDEventService") &&
                          service->init() && service->attach(resource);
    // IOHIDEventService::start registers itself after a successful handleStart.
    if (!attached || !service->start(resource)) {
        if (attached) service->detach(resource);
        OSSafeReleaseNULL(service);
    }
    return service;
}

void hidWorker(void *, wait_result_t) {
    do { waitForReport(); } while (!mailbox.read().valid());
    // A deferred load is asynchronous. Wait for IOHIDResource before looking
    // up the superclass. Never hold preModLoad's lock while waiting.
    const OSReturn result = OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily");
    if (result != kOSReturnSuccess && result != kOSKextReturnDeferred) {
        iceland_power_log("[als] IOHIDFamily load failed 0x%x\n", (unsigned)result);
        thread_terminate(current_thread());
        return;
    }
    // This worker owns the initial reference. SSC reset invalidates reported
    // data, but never hands a service pointer to the ADSP producer.
    IcelandAlsHid *service = nullptr;
    bool warned = false;
    bool registered = false;
    for (;;) {
        if (service && service->isInactive()) OSSafeReleaseNULL(service);
        if (!service && mailbox.read().valid()) {
            IOService *resource = waitForResource();
            if (resource && !resource->isInactive() && mailbox.read().valid()) {
                if (!registered && !registerClass()) {
                    resource->release();
                    iceland_power_log("[als] IOHIDEventService registration failed\n");
                    thread_terminate(current_thread());
                    return;
                }
                registered = true;
                if (mailbox.read().valid()) service = startSensor(resource);
            }
            OSSafeReleaseNULL(resource);
            if (service) {
                warned = false;
                iceland_power_log("[als] built-in IOHIDEventService started\n");
            } else if (mailbox.read().valid()) {
                if (!warned) iceland_power_log("[als] waiting for usable IOHIDResource\n");
                warned = true;
                IOSleep(1000);
                continue;
            }
        }
        if (service) service->flush();
        waitForReport();
    }
}
}  // namespace

extern "C" void iceland_als_hid_init(void) {
    static uint32_t started = 0;
    if (__atomic_exchange_n(&started, 1u, __ATOMIC_ACQ_REL)) return;
    thread_t worker = nullptr;
    if (kernel_thread_start(hidWorker, nullptr, &worker) == KERN_SUCCESS) {
        thread_deallocate(worker);
    } else {
        __atomic_store_n(&started, 0u, __ATOMIC_RELEASE);
        iceland_power_log("[als] HID worker start failed\n");
    }
}

extern "C" void iceland_als_online(bool up) {
    mailbox.reset(up);
    scheduleReport();
}

extern "C" void iceland_als_sample(uint32_t milliLux) {
    if (mailbox.sample(milliLux)) scheduleReport();
}
