// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <assert.h>
#include <stdint.h>

using IOReturn = int;
enum { kIOReturnSuccess, kIOReturnBadArgument, kIOReturnUnsupported };

struct IOExternalMethodArguments {
    const uint64_t *scalarInput = nullptr;
    uint32_t scalarInputCount = 0;
    const void *structureInput = nullptr;
    uint32_t structureInputSize = 0;
    const void *structureInputDescriptor = nullptr;
    uint64_t *scalarOutput = nullptr;
    uint32_t scalarOutputCount = 0;
    void *structureOutput = nullptr;
    uint32_t structureOutputSize = 0;
    void *structureOutputDescriptor = nullptr;
    uint32_t structureOutputDescriptorSize = 0;
};

#include "../OneiOSKeyStoreMigration.inc"

int main()
{
    uint64_t stashIn[] = {0, 0};
    uint64_t stashOut = 1;
    IOExternalMethodArguments stash;
    stash.scalarInput = stashIn;
    stash.scalarInputCount = 2;
    stash.scalarOutput = &stashOut;
    stash.scalarOutputCount = 1;
    assert(keystoreMigrationReply(34, &stash) == kIOReturnSuccess);
    assert(stashOut == 0 && stash.scalarOutputCount == 1);
    stash.scalarOutputCount = 0;
    stashOut = 1;
    assert(keystoreMigrationReply(34, &stash) == kIOReturnBadArgument && stashOut == 1);
    stash.scalarOutputCount = 1;
    stash.structureInputSize = 1;
    assert(keystoreMigrationReply(34, &stash) == kIOReturnBadArgument && stashOut == 1);

    const uint64_t bag = UINT64_MAX;
    uint8_t key[18] = {};
    uint8_t output[32] = {0x5a};
    IOExternalMethodArguments info;
    info.scalarInput = &bag;
    info.scalarInputCount = 1;
    info.structureInput = key;
    info.structureInputSize = sizeof key;
    info.structureOutput = output;
    info.structureOutputSize = sizeof output;
    assert(keystoreMigrationReply(93, &info) == kIOReturnSuccess);
    assert(info.structureOutputSize == 0 && output[0] == 0x5a);
    info.structureInput = nullptr;
    info.structureInputSize = 0;
    info.structureOutput = nullptr;
    info.structureOutputDescriptor = output;
    info.structureOutputDescriptorSize = 32768; // libaks's out-of-line reply.
    assert(keystoreMigrationReply(93, &info) == kIOReturnSuccess);
    assert(info.structureOutputDescriptorSize == 0 && output[0] == 0x5a);
    info.structureInputSize = sizeof key;
    assert(keystoreMigrationReply(93, &info) == kIOReturnBadArgument);
    info.structureInput = key;
    info.structureInputSize--;
    assert(keystoreMigrationReply(93, &info) == kIOReturnBadArgument);
    assert(keystoreMigrationReply(93, nullptr) == kIOReturnBadArgument);

    // Selector 65: aks_set_keybag_for_volume_with_cookie (2 scalars in, 48B volume/cookie struct in).
    uint64_t volIn[2] = {0, 0};
    uint8_t cookie[48] = {};
    IOExternalMethodArguments vol;
    vol.scalarInput = volIn;
    vol.scalarInputCount = 2;
    vol.structureInput = cookie;
    vol.structureInputSize = sizeof(cookie);
    assert(keystoreMigrationReply(65, &vol) == kIOReturnSuccess);
    vol.structureInput = nullptr;
    vol.structureInputSize = 0;
    vol.structureInputDescriptor = cookie;
    assert(keystoreMigrationReply(65, &vol) == kIOReturnSuccess);
    vol.structureInputDescriptor = nullptr;
    vol.structureInput = cookie;
    vol.structureInputSize = 47;
    assert(keystoreMigrationReply(65, &vol) == kIOReturnBadArgument);
    vol.structureInputSize = 48;
    vol.scalarInputCount = 1;
    assert(keystoreMigrationReply(65, &vol) == kIOReturnBadArgument);
    vol.scalarInputCount = 2;
    vol.scalarOutputCount = 1;
    assert(keystoreMigrationReply(65, &vol) == kIOReturnBadArgument);

    // Selector 107: seshat_sep_rm_init (0 inputs, 1 scalar out = 0 unlocked).
    uint64_t trmOut = 1;
    IOExternalMethodArguments trm;
    trm.scalarOutput = &trmOut;
    trm.scalarOutputCount = 1;
    assert(keystoreMigrationReply(107, &trm) == kIOReturnSuccess && trmOut == 0);
    trm.scalarInput = volIn;
    trm.scalarInputCount = 1;
    assert(keystoreMigrationReply(107, &trm) == kIOReturnBadArgument);
    trm.scalarInput = nullptr;
    trm.scalarInputCount = 0;
    trm.scalarOutputCount = 0;
    assert(keystoreMigrationReply(107, &trm) == kIOReturnBadArgument);
}
