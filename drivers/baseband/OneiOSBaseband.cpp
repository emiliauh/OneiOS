/*
 * SPDX-License-Identifier: MIT
 *
 * OneiOS: Option C Phase 2 opt-in virtual AppleBaseband IOKit driver (iokit universe).
 *
 * CRITICAL S24 Ultra & Default Boot Safety:
 *   Checks boot-arg `oneios-baseband` (default 0) AND `/baseband` device-tree node presence BEFORE
 *   allocating locks/rings or registering any IOKit service (`AppleBaseband*`). When `oneios-baseband=0`
 *   (or absent) or `/baseband` is absent, returns immediately without registering any service.
 *
 * When enabled (`oneios-baseband=1` AND `/baseband` present):
 *   - AppleBaseband (`baseband-chipset = "mav25"`) + AppleBasebandUserClient (selectors 0/1 return
 *     kIOReturnSuccess + 10 ms thread_call sending messageClients(0xe3ff8000) reset-ready notification).
 *   - AppleBasebandPCIMAVControl (`shouldBoot = 0`) + AppleBasebandPCIControlUserClient (shouldBoot -> 0).
 *   - AppleBasebandPCIMHIInterface (`"qmux1"`, `"qmux2"`, `"at"`) + AppleBasebandPCIUserClient
 *     (bounded RX ring buffer + IOLock, TX -> oneios_cell_send_qmux, RX via oneios_baseband_qmux_rx,
 *     blocking read via IOLockSleep without poll()).
 */
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <kern/thread_call.h>
#include <pexpert/device_tree.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>

#include "oneios_baseband.h"
#include "../cell/oneios_cell_proto.h"

extern "C" {
void proc_selfname(char *buf, int size);
int oneios_cell_send_qmux(uint8_t ch, const uint8_t *data, uint32_t len);
typedef void (*oneios_cell_qmux_rx_fn)(uint8_t ch, const uint8_t *buf, uint32_t len);
void oneios_cell_register_qmux_rx(oneios_cell_qmux_rx_fn cb);
}

#define BB_RX_RING_CAP         32u
#define BB_MSG_RESET_READY     0xe3ff8000u

enum {
	BB_MHI_SEL_TX        = 0,
	BB_MHI_SEL_RX        = 1,
	BB_MHI_SEL_INFO      = 2,
	BB_MHI_SEL_ARM_ASYNC = 3,
};

struct BbRxFrame {
	uint32_t len;
	uint8_t data[OB_CELL_QMUX_MAX_PAYLOAD];
};

class AppleBasebandPCIMHIInterface;

static AppleBasebandPCIMHIInterface *gMhiIfaces[4];

static IOReturn
bb_errno_to_ioreturn(int err)
{
	switch (err) {
	case 0: return kIOReturnSuccess;
	case EINVAL: return kIOReturnBadArgument;
	case ENXIO: return kIOReturnNotAttached;
	case EIO: return kIOReturnIOError;
	default: return kIOReturnError;
	}
}

/* ---- AppleBaseband & AppleBasebandUserClient ---- */

class AppleBaseband : public IOService {
	OSDeclareDefaultStructors(AppleBaseband);
public:
	thread_call_t fResetCall;
	bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
	void free(void) APPLE_KEXT_OVERRIDE;
	void scheduleResetReady(void);
	IOReturn newUserClient(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties,
	    IOUserClient **handler) APPLE_KEXT_OVERRIDE;
private:
	static void resetTimerFired(thread_call_param_t arg0, thread_call_param_t arg1);
};

OSDefineMetaClassAndStructors(AppleBaseband, IOService);

class AppleBasebandUserClient : public IOUserClient {
	OSDeclareDefaultStructors(AppleBasebandUserClient);
public:
	AppleBaseband *fProvider;
	bool initWithTask(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties) APPLE_KEXT_OVERRIDE;
	bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
	IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *dispatch,
	    OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBasebandUserClient, IOUserClient);

void
AppleBaseband::resetTimerFired(thread_call_param_t arg0, thread_call_param_t arg1)
{
	(void)arg1;
	AppleBaseband *self = static_cast<AppleBaseband *>(arg0);
	if (self != nullptr && !self->isInactive()) {
		self->messageClients(BB_MSG_RESET_READY);
	}
}

bool
AppleBaseband::start(IOService *provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	fResetCall = thread_call_allocate(resetTimerFired, this);
	if (fResetCall == nullptr) {
		return false;
	}
	return true;
}

void
AppleBaseband::free(void)
{
	if (fResetCall != nullptr) {
		thread_call_cancel(fResetCall);
		thread_call_free(fResetCall);
		fResetCall = nullptr;
	}
	IOService::free();
}

void
AppleBaseband::scheduleResetReady(void)
{
	if (fResetCall == nullptr || isInactive()) {
		return;
	}
	uint64_t deadline = 0;
	clock_interval_to_deadline(10, kMillisecondScale, &deadline);
	thread_call_enter_delayed(fResetCall, deadline);
}

IOReturn
AppleBaseband::newUserClient(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties,
    IOUserClient **handler)
{
	AppleBasebandUserClient *client = OSTypeAlloc(AppleBasebandUserClient);
	if (client == nullptr || !client->initWithTask(owningTask, securityID, type, properties)) {
		OSSafeReleaseNULL(client);
		return kIOReturnNoMemory;
	}
	if (!client->attach(this) || !client->start(this)) {
		client->detach(this);
		client->release();
		return kIOReturnError;
	}
	*handler = client;
	return kIOReturnSuccess;
}

bool
AppleBasebandUserClient::initWithTask(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties)
{
	fProvider = nullptr;
	return IOUserClient::initWithTask(owningTask, securityID, type, properties);
}

bool
AppleBasebandUserClient::start(IOService *provider)
{
	if (!IOUserClient::start(provider)) {
		return false;
	}
	fProvider = OSDynamicCast(AppleBaseband, provider);
	return fProvider != nullptr;
}

IOReturn
AppleBasebandUserClient::clientClose(void)
{
	fProvider = nullptr;
	terminate();
	return kIOReturnSuccess;
}

IOReturn
AppleBasebandUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch *dispatch, OSObject *target, void *reference)
{
	(void)dispatch;
	(void)target;
	(void)reference;
	if (args != nullptr) {
		for (uint32_t i = 0; i < args->scalarOutputCount; i++) {
			args->scalarOutput[i] = 0;
		}
		if (args->structureOutput != nullptr && args->structureOutputSize != 0) {
			bzero(args->structureOutput, args->structureOutputSize);
		}
	}
	if ((selector == 0 || selector == 1) && fProvider != nullptr) {
		fProvider->scheduleResetReady();
		return kIOReturnSuccess;
	}
	return kIOReturnSuccess;
}

/* ---- AppleBasebandPCIMAVControl & AppleBasebandPCIControlUserClient ---- */

class AppleBasebandPCIMAVControl : public IOService {
	OSDeclareDefaultStructors(AppleBasebandPCIMAVControl);
public:
	IOReturn newUserClient(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties,
	    IOUserClient **handler) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBasebandPCIMAVControl, IOService);

class AppleBasebandPCIControlUserClient : public IOUserClient {
	OSDeclareDefaultStructors(AppleBasebandPCIControlUserClient);
public:
	IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *dispatch,
	    OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBasebandPCIControlUserClient, IOUserClient);

IOReturn
AppleBasebandPCIMAVControl::newUserClient(task_t owningTask, void *securityID, UInt32 type,
    OSDictionary *properties, IOUserClient **handler)
{
	AppleBasebandPCIControlUserClient *client = OSTypeAlloc(AppleBasebandPCIControlUserClient);
	if (client == nullptr || !client->initWithTask(owningTask, securityID, type, properties)) {
		OSSafeReleaseNULL(client);
		return kIOReturnNoMemory;
	}
	if (!client->attach(this) || !client->start(this)) {
		client->detach(this);
		client->release();
		return kIOReturnError;
	}
	*handler = client;
	return kIOReturnSuccess;
}

IOReturn
AppleBasebandPCIControlUserClient::clientClose(void)
{
	terminate();
	return kIOReturnSuccess;
}

IOReturn
AppleBasebandPCIControlUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch *dispatch, OSObject *target, void *reference)
{
	(void)selector;
	(void)dispatch;
	(void)target;
	(void)reference;
	/* shouldBoot -> 0 */
	if (args != nullptr) {
		for (uint32_t i = 0; i < args->scalarOutputCount; i++) {
			args->scalarOutput[i] = 0;
		}
		if (args->structureOutput != nullptr && args->structureOutputSize != 0) {
			bzero(args->structureOutput, args->structureOutputSize);
		}
	}
	return kIOReturnSuccess;
}

/* ---- AppleBasebandPCIMHIInterface & AppleBasebandPCIUserClient ---- */

class AppleBasebandPCIUserClient;

class AppleBasebandPCIMHIInterface : public IOService {
	OSDeclareDefaultStructors(AppleBasebandPCIMHIInterface);
public:
	uint8_t fChannel;
	IOLock *fRxLock;
	BbRxFrame *fRing;
	uint32_t fHead;
	uint32_t fTail;
	uint32_t fCount;
	uint64_t fDropped;
	bool fAsyncArmed;
	OSAsyncReference64 fAsyncRef;
	AppleBasebandPCIUserClient *fAsyncClient;

	bool initChannel(uint8_t channel);
	void free(void) APPLE_KEXT_OVERRIDE;
	void enqueueRx(const uint8_t *buf, uint32_t len);
	IOReturn dequeueRx(bool nowait, uint8_t *outBuf, uint32_t outCap, IOMemoryDescriptor *outDesc,
	    uint32_t *outLen, const bool *closing);
	IOReturn newUserClient(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties,
	    IOUserClient **handler) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBasebandPCIMHIInterface, IOService);

class AppleBasebandPCIUserClient : public IOUserClient {
	OSDeclareDefaultStructors(AppleBasebandPCIUserClient);
public:
	AppleBasebandPCIMHIInterface *fIface;
	bool fClosing;
	static void notifyAsync(OSAsyncReference64 ref);
	static void releaseAsync(OSAsyncReference64 ref);
	bool initWithTask(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties) APPLE_KEXT_OVERRIDE;
	bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
	IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *dispatch,
	    OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBasebandPCIUserClient, IOUserClient);

void
AppleBasebandPCIUserClient::notifyAsync(OSAsyncReference64 ref)
{
	sendAsyncResult64(ref, kIOReturnSuccess, nullptr, 0);
}

void
AppleBasebandPCIUserClient::releaseAsync(OSAsyncReference64 ref)
{
	releaseAsyncReference64(ref);
}

bool
AppleBasebandPCIMHIInterface::initChannel(uint8_t channel)
{
	if (!IOService::init(nullptr)) {
		return false;
	}
	fChannel = channel;
	fHead = 0;
	fTail = 0;
	fCount = 0;
	fDropped = 0;
	fAsyncArmed = false;
	fAsyncClient = nullptr;
	fRxLock = IOLockAlloc();
	fRing = static_cast<BbRxFrame *>(IOMallocZeroData(sizeof(BbRxFrame) * BB_RX_RING_CAP));
	if (fRxLock == nullptr || fRing == nullptr) {
		if (fRing != nullptr) {
			IOFreeData(fRing, sizeof(BbRxFrame) * BB_RX_RING_CAP);
			fRing = nullptr;
		}
		if (fRxLock != nullptr) {
			IOLockFree(fRxLock);
			fRxLock = nullptr;
		}
		return false;
	}
	return true;
}

void
AppleBasebandPCIMHIInterface::free(void)
{
	if (fRxLock != nullptr) {
		IOLockLock(fRxLock);
		if (fAsyncArmed) {
			AppleBasebandPCIUserClient::releaseAsync(fAsyncRef);
			fAsyncArmed = false;
			fAsyncClient = nullptr;
		}
		IOLockUnlock(fRxLock);
		IOLockFree(fRxLock);
		fRxLock = nullptr;
	}
	if (fRing != nullptr) {
		IOFreeData(fRing, sizeof(BbRxFrame) * BB_RX_RING_CAP);
		fRing = nullptr;
	}
	IOService::free();
}

void
AppleBasebandPCIMHIInterface::enqueueRx(const uint8_t *buf, uint32_t len)
{
	if (fRxLock == nullptr || fRing == nullptr || buf == nullptr || len == 0 || len > OB_CELL_QMUX_MAX_PAYLOAD) {
		return;
	}
	OSAsyncReference64 asyncCopy = {};
	bool fireAsync = false;

	IOLockLock(fRxLock);
	if (fCount >= BB_RX_RING_CAP) {
		fHead = (fHead + 1u) % BB_RX_RING_CAP;
		fCount--;
		fDropped++;
	}
	BbRxFrame *slot = &fRing[fTail];
	slot->len = len;
	memcpy(slot->data, buf, len);
	fTail = (fTail + 1u) % BB_RX_RING_CAP;
	fCount++;
	if (fAsyncArmed) {
		bcopy(fAsyncRef, asyncCopy, sizeof(OSAsyncReference64));
		fAsyncArmed = false;
		fAsyncClient = nullptr;
		fireAsync = true;
	}
	IOLockWakeup(fRxLock, &fCount, false);
	IOLockUnlock(fRxLock);

	if (fireAsync) {
		AppleBasebandPCIUserClient::notifyAsync(asyncCopy);
		AppleBasebandPCIUserClient::releaseAsync(asyncCopy);
	}
}

IOReturn
AppleBasebandPCIMHIInterface::dequeueRx(bool nowait, uint8_t *outBuf, uint32_t outCap,
    IOMemoryDescriptor *outDesc, uint32_t *outLen, const bool *closing)
{
	if (fRxLock == nullptr || fRing == nullptr || outLen == nullptr) {
		return kIOReturnNotReady;
	}

	BbRxFrame frame;
	IOLockLock(fRxLock);
	while (fCount == 0u) {
		if (isInactive() || (closing != nullptr && __atomic_load_n(closing, __ATOMIC_ACQUIRE))) {
			IOLockUnlock(fRxLock);
			return kIOReturnAborted;
		}
		if (nowait) {
			IOLockUnlock(fRxLock);
			return kIOReturnTimeout;
		}
		if (IOLockSleep(fRxLock, &fCount, THREAD_ABORTSAFE) != THREAD_AWAKENED) {
			IOLockUnlock(fRxLock);
			return kIOReturnAborted;
		}
	}
	frame = fRing[fHead];
	fHead = (fHead + 1u) % BB_RX_RING_CAP;
	fCount--;
	IOLockUnlock(fRxLock);

	uint32_t cap = outDesc != nullptr ? static_cast<uint32_t>(outDesc->getLength()) : outCap;
	if (cap < frame.len) {
		return kIOReturnNoSpace;
	}
	if (outDesc != nullptr) {
		IOReturn r = outDesc->prepare(kIODirectionIn);
		if (r != kIOReturnSuccess) {
			return r;
		}
		IOByteCount wrote = outDesc->writeBytes(0, frame.data, frame.len);
		outDesc->complete(kIODirectionIn);
		if (wrote != frame.len) {
			return kIOReturnVMError;
		}
	} else if (outBuf != nullptr) {
		memcpy(outBuf, frame.data, frame.len);
	} else {
		return kIOReturnBadArgument;
	}
	*outLen = frame.len;
	return kIOReturnSuccess;
}

IOReturn
AppleBasebandPCIMHIInterface::newUserClient(task_t owningTask, void *securityID, UInt32 type,
    OSDictionary *properties, IOUserClient **handler)
{
	AppleBasebandPCIUserClient *client = OSTypeAlloc(AppleBasebandPCIUserClient);
	if (client == nullptr || !client->initWithTask(owningTask, securityID, type, properties)) {
		OSSafeReleaseNULL(client);
		return kIOReturnNoMemory;
	}
	if (!client->attach(this) || !client->start(this)) {
		client->detach(this);
		client->release();
		return kIOReturnError;
	}
	*handler = client;
	return kIOReturnSuccess;
}

bool
AppleBasebandPCIUserClient::initWithTask(task_t owningTask, void *securityID, UInt32 type,
    OSDictionary *properties)
{
	fIface = nullptr;
	fClosing = false;
	return IOUserClient::initWithTask(owningTask, securityID, type, properties);
}

bool
AppleBasebandPCIUserClient::start(IOService *provider)
{
	if (!IOUserClient::start(provider)) {
		return false;
	}
	fIface = OSDynamicCast(AppleBasebandPCIMHIInterface, provider);
	return fIface != nullptr;
}

IOReturn
AppleBasebandPCIUserClient::clientClose(void)
{
	__atomic_store_n(&fClosing, true, __ATOMIC_RELEASE);
	if (fIface != nullptr && fIface->fRxLock != nullptr) {
		IOLockLock(fIface->fRxLock);
		if (fIface->fAsyncArmed && fIface->fAsyncClient == this) {
			releaseAsyncReference64(fIface->fAsyncRef);
			fIface->fAsyncArmed = false;
			fIface->fAsyncClient = nullptr;
		}
		IOLockWakeup(fIface->fRxLock, &fIface->fCount, false);
		IOLockUnlock(fIface->fRxLock);
	}
	fIface = nullptr;
	terminate();
	return kIOReturnSuccess;
}

IOReturn
AppleBasebandPCIUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch *dispatch, OSObject *target, void *reference)
{
	(void)dispatch;
	(void)target;
	(void)reference;
	if (fIface == nullptr || args == nullptr) {
		return kIOReturnNotReady;
	}
	if (selector == BB_MHI_SEL_TX) {
		uint8_t buf[OB_CELL_QMUX_MAX_PAYLOAD];
		uint32_t len = args->structureInputDescriptor != nullptr
		    ? static_cast<uint32_t>(args->structureInputDescriptor->getLength())
		    : args->structureInputSize;
		if (len == 0 || len > sizeof(buf)) {
			return kIOReturnBadArgument;
		}
		if (args->structureInputDescriptor != nullptr) {
			IOMemoryDescriptor *md = args->structureInputDescriptor;
			IOReturn r = md->prepare(kIODirectionOut);
			if (r != kIOReturnSuccess) {
				return r;
			}
			IOByteCount n = md->readBytes(0, buf, len);
			md->complete(kIODirectionOut);
			if (n != len) {
				return kIOReturnVMError;
			}
		} else if (args->structureInput != nullptr) {
			memcpy(buf, args->structureInput, len);
		} else {
			return kIOReturnBadArgument;
		}
		return bb_errno_to_ioreturn(oneios_cell_send_qmux(fIface->fChannel, buf, len));
	}
	if (selector == BB_MHI_SEL_RX) {
		bool nowait = args->scalarInputCount >= 1 && args->scalarInput[0] != 0;
		uint32_t outLen = 0;
		IOReturn r = fIface->dequeueRx(nowait,
		    static_cast<uint8_t *>(args->structureOutput), args->structureOutputSize,
		    args->structureOutputDescriptor, &outLen, &fClosing);
		if (r != kIOReturnSuccess) {
			return r;
		}
		if (args->structureOutputDescriptor == nullptr) {
			args->structureOutputSize = outLen;
		}
		if (args->scalarOutputCount >= 1) {
			args->scalarOutput[0] = outLen;
			args->scalarOutputCount = 1;
		}
		return kIOReturnSuccess;
	}
	if (selector == BB_MHI_SEL_INFO) {
		IOLockLock(fIface->fRxLock);
		uint32_t pending = fIface->fCount;
		uint64_t dropped = fIface->fDropped;
		IOLockUnlock(fIface->fRxLock);
		if (args->scalarOutputCount >= 1) {
			args->scalarOutput[0] = fIface->fChannel;
		}
		if (args->scalarOutputCount >= 2) {
			args->scalarOutput[1] = pending;
		}
		if (args->scalarOutputCount >= 3) {
			args->scalarOutput[2] = dropped;
		}
		return kIOReturnSuccess;
	}
	if (selector == BB_MHI_SEL_ARM_ASYNC) {
		if (args->asyncReference == nullptr || args->asyncReferenceCount < kOSAsyncRef64Count) {
			return kIOReturnBadArgument;
		}
		OSAsyncReference64 asyncCopy = {};
		bool fireNow = false;
		IOLockLock(fIface->fRxLock);
		if (fIface->fAsyncArmed) {
			releaseAsyncReference64(fIface->fAsyncRef);
		}
		bcopy(args->asyncReference, fIface->fAsyncRef, sizeof(OSAsyncReference64));
		fIface->fAsyncArmed = true;
		fIface->fAsyncClient = this;
		if (fIface->fCount > 0u) {
			bcopy(fIface->fAsyncRef, asyncCopy, sizeof(OSAsyncReference64));
			fIface->fAsyncArmed = false;
			fIface->fAsyncClient = nullptr;
			fireNow = true;
		}
		IOLockUnlock(fIface->fRxLock);
		if (fireNow) {
			notifyAsync(asyncCopy);
			releaseAsync(asyncCopy);
		}
		return kIOReturnSuccess;
	}
	return kIOReturnUnsupported;
}

extern "C" void
oneios_baseband_qmux_rx(uint8_t channel, const uint8_t *buf, uint32_t len)
{
	if (!ob_cell_qmux_channel_valid(channel)) {
		return;
	}
	AppleBasebandPCIMHIInterface *iface = __atomic_load_n(&gMhiIfaces[channel], __ATOMIC_ACQUIRE);
	if (iface != nullptr) {
		iface->enqueueRx(buf, len);
	}
}

extern "C" void
oneios_baseband_start(void)
{
	static bool tried;
	uint32_t bb = 0;

	if (tried) {
		return;
	}
	tried = true;

	(void)PE_parse_boot_argn("oneios-baseband", &bb, sizeof(bb));
	if (bb == 0) {
		return;
	}

	DTEntry bbNode = nullptr;
	if (SecureDTLookupEntry(NULL, "/baseband", &bbNode) != kSuccess) {
		IOLog("ONEIOS BASEBAND: off: no /baseband device tree node\n");
		return;
	}

	IOService *resources = IOService::getResourceService();
	if (resources == nullptr) {
		IOLog("ONEIOS BASEBAND: off: no IOResources\n");
		return;
	}

	AppleBaseband *baseband = OSTypeAlloc(AppleBaseband);
	if (baseband == nullptr || !baseband->init()) {
		OSSafeReleaseNULL(baseband);
		return;
	}
	baseband->setName("AppleBaseband");
	baseband->setProperty("baseband-chipset", "mav25");
	if (!baseband->attach(resources) || !baseband->start(resources)) {
		baseband->detach(resources);
		baseband->release();
		IOLog("ONEIOS BASEBAND: off: AppleBaseband failed to start\n");
		return;
	}
	baseband->registerService();

	AppleBasebandPCIMAVControl *mavCtrl = OSTypeAlloc(AppleBasebandPCIMAVControl);
	if (mavCtrl != nullptr && mavCtrl->init()) {
		mavCtrl->setName("AppleBasebandPCIMAVControl");
		if (OSNumber *zero = OSNumber::withNumber(0ULL, 32)) {
			mavCtrl->setProperty("shouldBoot", zero);
			zero->release();
		}
		if (mavCtrl->attach(baseband) && mavCtrl->start(baseband)) {
			mavCtrl->registerService();
		} else {
			mavCtrl->detach(baseband);
		}
	}
	OSSafeReleaseNULL(mavCtrl);

	static const struct {
		uint8_t ch;
		const char *name;
	} mhiDefs[3] = {
		{ OB_CELL_QMUX_CH_QMUX1, "qmux1" },
		{ OB_CELL_QMUX_CH_QMUX2, "qmux2" },
		{ OB_CELL_QMUX_CH_AT,    "at" },
	};
	for (unsigned i = 0; i < 3; i++) {
		AppleBasebandPCIMHIInterface *mhi = OSTypeAlloc(AppleBasebandPCIMHIInterface);
		if (mhi == nullptr || !mhi->initChannel(mhiDefs[i].ch)) {
			OSSafeReleaseNULL(mhi);
			continue;
		}
		mhi->setName(mhiDefs[i].name);
		mhi->setProperty("Name", mhiDefs[i].name);
		if (OSNumber *chNum = OSNumber::withNumber(mhiDefs[i].ch, 32)) {
			mhi->setProperty("Channel", chNum);
			chNum->release();
		}
		if (mhi->attach(baseband) && mhi->start(baseband)) {
			__atomic_store_n(&gMhiIfaces[mhiDefs[i].ch], mhi, __ATOMIC_RELEASE);
			mhi->registerService();
		} else {
			mhi->detach(baseband);
		}
		mhi->release();
	}

	oneios_cell_register_qmux_rx(oneios_baseband_qmux_rx);
	baseband->release();
	IOLog("ONEIOS BASEBAND: on: AppleBaseband (mav25), AppleBasebandPCIMAVControl, MHI (qmux1, qmux2, at)\n");
}
