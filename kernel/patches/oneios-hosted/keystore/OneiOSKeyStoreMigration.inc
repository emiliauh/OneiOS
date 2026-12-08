// SPDX-License-Identifier: BSD-2-Clause-Patent

static IOReturn keystoreMigrationReply(uint32_t selector, IOExternalMethodArguments *args)
{
    if (!args) return kIOReturnBadArgument;
    switch (selector) {
    case 34: // aks_stash_load: {bag handle, flags} in, boolean "stash loaded" out.
        if (args->scalarInputCount != 2 || !args->scalarInput || args->scalarOutputCount != 1 || !args->scalarOutput ||
            args->structureInputSize || args->structureInputDescriptor ||
            args->structureOutputSize || args->structureOutputDescriptor) return kIOReturnBadArgument;
        // The hosted system bag is available from boot. There is no separate stash.
        args->scalarOutput[0] = 0;
        return kIOReturnSuccess;
    case 65: // aks_set_keybag_for_volume_with_cookie: {bag handle, flags} in, 48-byte volume/cookie struct in.
        if (args->scalarInputCount != 2 || !args->scalarInput || args->scalarOutputCount ||
            args->structureOutputSize || args->structureOutputDescriptor)
            return kIOReturnBadArgument;
        if (args->structureInputDescriptor) {
            if (args->structureInputSize) return kIOReturnBadArgument;
        } else if (args->structureInputSize != 48 || !args->structureInput) {
            return kIOReturnBadArgument;
        }
        // Data uses software owner-dataprotect (0022/0127), so no encrypted volume keybag exists to bind.
        return kIOReturnSuccess;
    case 93: // aks_get_internal_info_for_key: bag handle and optional 18-byte key identifier.
        if (args->scalarInputCount != 1 || !args->scalarInput || args->scalarOutputCount ||
            args->structureInputDescriptor ||
            (args->structureInputSize && (args->structureInputSize != 18 || !args->structureInput)) ||
            (args->structureOutputSize && !args->structureOutput && !args->structureOutputDescriptor))
            return kIOReturnBadArgument;
        // Libaks accepts zero bytes. The software service has no SEP key metadata.
        args->structureOutputSize = 0;
        args->structureOutputDescriptorSize = 0;
        return kIOReturnSuccess;
    case 107: // seshat_sep_rm_init: no inputs, returns 1 scalar (0 = unlocked / ready TRM state).
        if (args->scalarInputCount != 0 || args->scalarOutputCount != 1 || !args->scalarOutput ||
            args->structureInputSize || args->structureInputDescriptor ||
            args->structureOutputSize || args->structureOutputDescriptor)
            return kIOReturnBadArgument;
        args->scalarOutput[0] = 0;
        return kIOReturnSuccess;
    default:
        return kIOReturnUnsupported;
    }
}
