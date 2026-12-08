// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// OneiOS: Stage 3 guest cellular data Ethernet controller & interface, en1, over /arm-io/ethernet
// (drivers/net/oneios_eth_virtio.{c,h} paired with runtime/bridges/devices/virtio_net.rs).
//
// Subclasses the kernel collection's IOEthernetController and IOEthernetInterface alongside OneiOSWifi.cpp,
// binding every overridden/parent virtual slot against IONetworkingFamily-188 / IONetworking-24A446-v54.json
// through build-oneios-net (no non-virtual family calls). Leaves en0 (Wi-Fi) untouched and stays inert when
// /arm-io/ethernet is absent or oneios-eth=0 is passed.

#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOService.h>
#include <IOKit/network/IOEthernetController.h>
#include <IOKit/network/IOEthernetInterface.h>
#include <IOKit/network/IONetworkMedium.h>
#include <IOKit/network/IOOutputQueue.h>
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/mach_time.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_media.h>
#include <net/kpi_interface.h>
#include <pexpert/pexpert.h>
#include <sys/proc.h>
#include <sys/sockio.h>
#include "oneios_eth_virtio.h"
#include "oneios_pdp.h"

extern "C" {
void oneios_eth_set_registered(bool ready);
void oneios_eth_start(void);
volatile uint32_t oneios_eth_driver_stage;
volatile uint64_t oneios_eth_rx, oneios_eth_tx, oneios_eth_dropped;
}

#define ETH_SPEED (1000ULL * 1000 * 1000)

namespace {

static bool gEthRegistered;
static thread_call_t gUpCall;
static ifnet_t gUpIf;
static uint64_t gStartTime;

static uint32_t since_start_ms() {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time() - gStartTime, &ns);
    return static_cast<uint32_t>(ns / 1000000ULL);
}

static void bring_up(thread_call_param_t, thread_call_param_t) {
    ifnet_t ifp = __atomic_load_n(&gUpIf, __ATOMIC_ACQUIRE);
    if (!ifp) return;
    if (ifnet_flags(ifp) & IFF_UP) {
        IOLog("ONEIOS ETH: %s%u already up when driver checked\n", ifnet_name(ifp), ifnet_unit(ifp));
        return;
    }
    errno_t error = ifnet_set_flags(ifp, IFF_UP, IFF_UP);
    if (!error) error = ifnet_ioctl(ifp, 0, SIOCSIFFLAGS, nullptr);
    const uint32_t ms = since_start_ms();
    IOLog("ONEIOS ETH: %s%u brought up by driver when attached (+%u.%03u s) -> %d\n",
          ifnet_name(ifp), ifnet_unit(ifp), ms / 1000, ms % 1000, error);
}

static void schedule_bring_up(ifnet_t ifp) {
    uint32_t on = 1;
    PE_parse_boot_argn("oneios-eth-up", &on, sizeof on);
    if (!on || !ifp) return;
    if (!gUpCall) gUpCall = thread_call_allocate(bring_up, nullptr);
    if (!gUpCall) return;
    __atomic_store_n(&gUpIf, ifp, __ATOMIC_RELEASE);
    uint64_t at = 0;
    clock_interval_to_deadline(50, kMillisecondScale, &at);
    thread_call_enter_delayed(gUpCall, at);
}

}  // namespace

class OneiOSEthernetInterface : public IOEthernetInterface {
    OSDeclareDefaultStructors(OneiOSEthernetInterface)
    typedef IOEthernetInterface super;
public:
    bool initIfnetParams(struct ifnet_init_params *params) override {
        if (!super::initIfnetParams(params)) return false;
        char name[16];
        snprintf(name, sizeof name, "%s%u", params->name, params->unit);
        setProperty("IOInterfaceName", name);
        // Mark as non-built-in Ethernet so configd PreferencesMonitor auto-creates a DHCP
        // service for en1 even when preferences.plist has no pre-seeded Ethernet entry.
        setProperty("IOBuiltin", kOSBooleanFalse);
        IOLog("ONEIOS ETH: named %s builtin=false (+%u ms)\n", name, since_start_ms());
        return true;
    }

    IOReturn attachToDataLinkLayer(IOOptionBits options, void *parameter) override {
        const IOReturn result = super::attachToDataLinkLayer(options, parameter);
        if (result == kIOReturnSuccess) schedule_bring_up(getIfnet());
        return result;
    }
};
OSDefineMetaClassAndStructors(OneiOSEthernetInterface, IOEthernetInterface)

class OneiOSEthernetController : public IOEthernetController {
    OSDeclareDefaultStructors(OneiOSEthernetController)
    typedef IOEthernetController super;

    IOEthernetAddress address;
    IONetworkInterface *interface;
    IONetworkMedium *medium;
    IOLock *linkLock;
    bool enabled;
    bool linkUp;

    static OneiOSEthernetController *gSelf;

    void applyLinkLocked() {
        if (!medium) return;
        const bool active = enabled && linkUp;
        setLinkStatus(active ? (kIONetworkLinkValid | kIONetworkLinkActive) : kIONetworkLinkValid,
                      medium, active ? ETH_SPEED : 0);
    }

public:
    static void linkChanged(bool up) {
        OneiOSEthernetController *self = __atomic_load_n(&gSelf, __ATOMIC_ACQUIRE);
        if (!self) return;
        if (self->linkLock) IOLockLock(self->linkLock);
        const bool changed = self->linkUp != up;
        self->linkUp = up;
        self->applyLinkLocked();
        if (self->linkLock) IOLockUnlock(self->linkLock);
        if (changed) IOLog("ONEIOS ETH: carrier %s\n", up ? "up" : "down");
    }

    static void rxFrame(const void *frame, unsigned length) {
        OneiOSEthernetController *self = __atomic_load_n(&gSelf, __ATOMIC_ACQUIRE);
        if (self) self->input(frame, length);
    }

    bool initWithState(const uint8_t mac[6], bool initialLinkUp) {
        if (!super::init(nullptr)) return false;
        memcpy(address.bytes, mac, kIOEthernetAddressSize);
        linkLock = IOLockAlloc();
        if (!linkLock) return false;
        linkUp = initialLinkUp;
        return true;
    }

    void free() override {
        if (__atomic_load_n(&gSelf, __ATOMIC_RELAXED) == this) {
            __atomic_store_n(&gSelf, nullptr, __ATOMIC_RELEASE);
        }
        OSSafeReleaseNULL(interface);
        OSSafeReleaseNULL(medium);
        if (linkLock) {
            IOLockFree(linkLock);
            linkLock = nullptr;
        }
        super::free();
    }

    IONetworkInterface *createInterface() override {
        OneiOSEthernetInterface *netif = OSTypeAlloc(OneiOSEthernetInterface);
        if (netif && !netif->init(this)) OSSafeReleaseNULL(netif);
        return netif;
    }

    bool start(IOService *provider) override {
        if (!super::start(provider)) return false;
        const OSSymbol *mediumClass = OSSymbol::withCString("IONetworkMedium");
        OSObject *object = mediumClass ? OSMetaClass::allocClassWithName(mediumClass) : nullptr;
        OSSafeReleaseNULL(mediumClass);
        medium = object && object->metaCast("IONetworkMedium") ? reinterpret_cast<IONetworkMedium *>(object) : nullptr;
        if (!medium) OSSafeReleaseNULL(object);
        if (medium && !medium->init(kIOMediumEthernetAuto, ETH_SPEED, 0, 0, "Ethernet auto")) {
            OSSafeReleaseNULL(medium);
        }
        OSDictionary *media = OSDictionary::withCapacity(1);
        bool published = medium && media && medium->getName() &&
                         media->setObject(medium->getName(), medium) &&
                         publishMediumDictionary(media);
        OSSafeReleaseNULL(media);
        if (!published) return false;

        setSelectedMedium(medium);
        if (linkLock) IOLockLock(linkLock);
        const bool up = linkUp;
        setLinkStatus(up ? (kIONetworkLinkValid | kIONetworkLinkActive) : kIONetworkLinkValid,
                      medium, up ? ETH_SPEED : 0);
        if (linkLock) IOLockUnlock(linkLock);

        if (!attachInterface(&interface, true)) return false;
        __atomic_store_n(&gSelf, this, __ATOMIC_RELEASE);
        return true;
    }

    IOReturn getHardwareAddress(IOEthernetAddress *addressOut) override {
        if (!addressOut) return kIOReturnBadArgument;
        *addressOut = address;
        return kIOReturnSuccess;
    }

    IOReturn setHardwareAddress(const IOEthernetAddress *addressIn) override {
        (void)addressIn;
        return kIOReturnUnsupported;
    }

    IOReturn enable(IONetworkInterface *client) override {
        (void)client;
        if (linkLock) IOLockLock(linkLock);
        __atomic_store_n(&enabled, true, __ATOMIC_RELEASE);
        applyLinkLocked();
        const bool up = linkUp;
        if (linkLock) IOLockUnlock(linkLock);
        IOLog("ONEIOS ETH: interface enabled (en1 up, carrier %s)\n", up ? "up" : "down");
        return kIOReturnSuccess;
    }

    IOReturn disable(IONetworkInterface *client) override {
        (void)client;
        if (linkLock) IOLockLock(linkLock);
        __atomic_store_n(&enabled, false, __ATOMIC_RELEASE);
        applyLinkLocked();
        if (linkLock) IOLockUnlock(linkLock);
        return kIOReturnSuccess;
    }

    UInt32 outputPacket(mbuf_t packet, void *parameter) override {
        (void)parameter;
        uint8_t frame[OEV_FRAME_MAX];
        if (!packet) {
            oneios_eth_dropped = oneios_eth_dropped + 1;
            return kIOReturnOutputSuccess;
        }
        size_t length = mbuf_pkthdr_len(packet);
        bool txReady = __atomic_load_n(&enabled, __ATOMIC_ACQUIRE) &&
                       __atomic_load_n(&linkUp, __ATOMIC_ACQUIRE);
        if (txReady && length >= OEV_FRAME_MIN && length <= sizeof frame &&
            mbuf_copydata(packet, 0, length, frame) == 0 &&
            oneios_eth_virtio_tx(frame, static_cast<unsigned>(length)) == 0) {
            oneios_eth_tx = oneios_eth_tx + 1;
        } else {
            oneios_eth_dropped = oneios_eth_dropped + 1;
        }
        freePacket(packet);
        return kIOReturnOutputSuccess;
    }

    IOReturn setPromiscuousMode(bool active) override { (void)active; return kIOReturnSuccess; }
    IOReturn setMulticastMode(bool active) override { (void)active; return kIOReturnSuccess; }
    IOReturn setMulticastList(IOEthernetAddress *addresses, UInt32 count) override {
        (void)addresses;
        (void)count;
        return kIOReturnSuccess;
    }

    void input(const void *frame, unsigned length) {
        if (!interface || !__atomic_load_n(&enabled, __ATOMIC_ACQUIRE) ||
            length < OEV_FRAME_MIN || length > OEV_FRAME_MAX) {
            oneios_eth_dropped = oneios_eth_dropped + 1;
            return;
        }
        mbuf_t packet = allocatePacket(length);
        if (!packet) {
            oneios_eth_dropped = oneios_eth_dropped + 1;
            return;
        }
        if (mbuf_copyback(packet, 0, length, frame, MBUF_DONTWAIT) != 0) {
            freePacket(packet);
            oneios_eth_dropped = oneios_eth_dropped + 1;
            return;
        }
        oneios_eth_rx = oneios_eth_rx + 1;
        interface->inputPacket(packet, length);
    }
};
OSDefineMetaClassAndStructors(OneiOSEthernetController, IOEthernetController)
OneiOSEthernetController *OneiOSEthernetController::gSelf;

static int eth_if_attach(const uint8_t mac[6], bool link_up) {
    IOService *resources = IOService::getResourceService();
    if (!__atomic_load_n(&gEthRegistered, __ATOMIC_ACQUIRE) || !resources) return -1;

    IOService *nub = OSTypeAlloc(IOService);
    if (!nub || !nub->init()) {
        OSSafeReleaseNULL(nub);
        return -1;
    }
    nub->setName("oneios-eth");
    nub->setProperty("built-in", kOSBooleanFalse);
    nub->setProperty("IOModel", "OneiOS Cellular Data");
    static const uint32_t kUnitEn1 = 1;
    nub->setProperty("network-interface-unit-en", const_cast<uint32_t *>(&kUnitEn1), sizeof kUnitEn1);
    if (!nub->attach(resources)) {
        nub->release();
        return -1;
    }

    OneiOSEthernetController *controller = OSTypeAlloc(OneiOSEthernetController);
    if (!controller || !controller->initWithState(mac, link_up)) {
        OSSafeReleaseNULL(controller);
        nub->detach(resources);
        nub->release();
        return -1;
    }
    if (!controller->attach(nub)) {
        controller->release();
        nub->detach(resources);
        nub->release();
        return -1;
    }
    if (!controller->start(nub)) {
        controller->detach(nub);
        controller->release();
        nub->detach(resources);
        nub->release();
        IOLog("ONEIOS ETH: off: controller did not start\n");
        return -1;
    }
    nub->release();
    oneios_eth_driver_stage = 4;
    IOLog("ONEIOS ETH: on: en1 Ethernet attached, address %02x:%02x:%02x:%02x:%02x:%02x, link %s\n",
          mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], link_up ? "up" : "down");
    return 0;
}

void oneios_eth_set_registered(bool ready) {
    __atomic_store_n(&gEthRegistered, ready, __ATOMIC_RELEASE);
    if (ready) oneios_eth_driver_stage = 3;
}

void oneios_eth_start(void) {
    uint32_t pdp = 0;
    PE_parse_boot_argn("oneios-pdp", &pdp, sizeof pdp);
    if (pdp != 0) {
        IOLog("ONEIOS ETH: deferred to pdp_ip0 (oneios-pdp=1)\n");
        oneios_pdp_start();
        return;
    }
    uint32_t enabled = 1;
    PE_parse_boot_argn("oneios-eth", &enabled, sizeof enabled);
    if (!enabled) {
        IOLog("ONEIOS ETH: off (oneios-eth=0)\n");
        return;
    }
    if (!__atomic_load_n(&gEthRegistered, __ATOMIC_ACQUIRE)) return;
    gStartTime = mach_absolute_time();
    oneios_eth_virtio_start(eth_if_attach,
                            OneiOSEthernetController::rxFrame,
                            OneiOSEthernetController::linkChanged);
}
