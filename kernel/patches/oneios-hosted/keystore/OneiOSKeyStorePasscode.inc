// SPDX-License-Identifier: BSD-2-Clause-Patent
// Included by OneiOSKeyStore.cpp (and host tests) for opt-in passcode & keybag lock/unlock state.
// Requires the includer to provide:
//   IOLock *gPasscodeLock, IOLockAlloc/IOLockLock/IOLockUnlock
//   SHA256_CTX, SHA256_Init, SHA256_Update, SHA256_Final
//   read_random(void *, unsigned int)
//   uint64_t aksPasscodeNowNs(void)
//   int aksPasscodeCopyIn(uint64_t uaddr, uint32_t len, uint8_t *out)
//   void aksPasscodeNotify(void)
//   void aksPasscodeNotifyFirstUnlock(void)
//   bool aksPasscodeDtEnabled(void)
//   bool aksPasscodeTeeActive(void)
//   IOReturn aksPasscodeTeeSealMaster(const uint8_t *master, uint32_t masterLen,
//                                     uint8_t *outEnv, uint32_t outCap, uint32_t *outLen)
//   IOReturn aksPasscodeTeeOpenMaster(const uint8_t *env, uint32_t envLen,
//                                     uint8_t *outMaster, uint32_t outCap, uint32_t *outLen)

extern "C" {
volatile uint32_t oneios_aks_passcode = 0;
}

namespace {
constexpr uint32_t kAksSlsUnlocked = 0;
constexpr uint32_t kAksSlsLocked = 1;
constexpr uint32_t kAksSlsNoPasscode = 3;

constexpr uint32_t kKeybagStateLocked = 1u << 0;
constexpr uint32_t kKeybagStateNoPin = 1u << 1;
constexpr uint32_t kKeybagStateUnlockedSinceBoot = 1u << 2;

constexpr uint32_t kPasscodeSaltBytes = 16;
constexpr uint32_t kPasscodeHashBytes = 32;
constexpr uint32_t kPasscodeMasterBytes = 32;
constexpr uint32_t kPasscodeEnvelopeBytes = 68;
constexpr uint32_t kPasscodeMaxBytes = 256;
constexpr uint32_t kPasscodeIterations = 1000;
constexpr uint32_t kPasscodeFreeFailures = 5;
constexpr uint32_t kPasscodeBaseBackoffSec = 60;
constexpr uint32_t kPasscodeMaxBackoffSec = 900;

constexpr IOReturn kAksBadPassword = (IOReturn)0xe007c008;
constexpr IOReturn kAksNoPermission = (IOReturn)0xe00002e2;
constexpr IOReturn kAksNotPermitted = kAksNoPermission;
constexpr IOReturn kAksBusy = (IOReturn)0xe00002d5;
constexpr IOReturn kAksUnsupportedSel = (IOReturn)0xe00002c7;

constexpr uint32_t kAksSelLockState = 7;
constexpr uint32_t kAksSelLockDevice = 8;
constexpr uint32_t kAksSelUnlockDevice = 9;
constexpr uint32_t kAksSelUnlockBag = 12;
constexpr uint32_t kAksSelLockBag = 13;
constexpr uint32_t kAksSelChangeSecret = 15;
constexpr uint32_t kAksSelDeviceState = 17;
constexpr uint32_t kAksSelAssertHold = 26;
constexpr uint32_t kAksSelGetBagUuid = 31;
constexpr uint32_t kAksSelLockDeviceNow = 32;
constexpr uint32_t kAksSelExtendedDeviceState = 35;
constexpr uint32_t kAksSelGeneration = 40;
constexpr uint32_t kAksSelVerifyPassword = 42;
constexpr uint32_t kAksSelChangeSecretEpilogue = 105;

constexpr uint64_t kPasscodeTempBagHandle = 0x51;

const uint8_t kPasscodeBagUuid[16] = {
    0x4f, 0x6e, 0x65, 0x49, 0x4f, 0x53, 0x4b, 0x53,
    0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
};

constexpr uint32_t kPasscodeSystemHandle = 0;
constexpr uint64_t kNsecPerSec = 1000000000ULL;

struct PasscodeState {
    bool has_passcode;
    bool locked;
    bool unlocked_since_boot;
    bool master_sealed_valid;
    uint64_t epoch;
    uint32_t failed_attempts;
    uint64_t backoff_until_ns;
    uint8_t salt[kPasscodeSaltBytes];
    uint8_t hash[kPasscodeHashBytes];
    uint8_t master_key[kPasscodeMasterBytes];
    uint8_t sealed_master[kPasscodeEnvelopeBytes];
};

IOLock *gPasscodeLock = nullptr;
PasscodeState gPasscode = {};

inline bool oneios_aks_passcode_enabled(void)
{
    return oneios_aks_passcode == 1;
}

void passcodeWipe(void *data, size_t size)
{
    auto *bytes = static_cast<volatile uint8_t *>(data);
    while (size--) *bytes++ = 0;
}

int acmResolveSecretStatus(uint8_t *buf, uint32_t *len, uint32_t cap);
bool acmContextHasFreshBiometry(const uint8_t *ctxId, uint64_t nowNs);

bool passcodeResolveSecret(uint8_t *buf, uint32_t *len)
{
    if (!buf || !len || *len != 16u) return true;
    return acmResolveSecretStatus(buf, len, kPasscodeMaxBytes) >= 0;
}

bool passcodeCtEqual(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

void passcodeSha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    if (len) SHA256_Update(&ctx, data, len);
    SHA256_Final(out, &ctx);
    passcodeWipe(&ctx, sizeof(ctx));
}

void passcodeHmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen, uint8_t out[32])
{
    uint8_t block[64] = {};
    if (keyLen > 64) {
        passcodeSha256(key, keyLen, block);
    } else if (keyLen) {
        memcpy(block, key, keyLen);
    }
    uint8_t pad[64], inner[32];
    for (unsigned i = 0; i < 64; ++i) pad[i] = static_cast<uint8_t>(block[i] ^ 0x36);
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, pad, 64);
    if (msgLen) SHA256_Update(&ctx, msg, msgLen);
    SHA256_Final(inner, &ctx);
    for (unsigned i = 0; i < 64; ++i) pad[i] = static_cast<uint8_t>(block[i] ^ 0x5c);
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, pad, 64);
    SHA256_Update(&ctx, inner, 32);
    SHA256_Final(out, &ctx);
    passcodeWipe(block, sizeof(block));
    passcodeWipe(pad, sizeof(pad));
    passcodeWipe(inner, sizeof(inner));
    passcodeWipe(&ctx, sizeof(ctx));
}

void passcodePbkdf2(const uint8_t *secret, size_t secretLen, const uint8_t *salt, size_t saltLen,
                    uint32_t iterations, uint8_t out[kPasscodeHashBytes])
{
    uint8_t key[64] = {}, ipad[64], opad[64], u[32], t[32];
    if (secretLen > 64) {
        passcodeSha256(secret, secretLen, key);
    } else if (secretLen) {
        memcpy(key, secret, secretLen);
    }
    for (unsigned i = 0; i < 64; ++i) {
        ipad[i] = static_cast<uint8_t>(key[i] ^ 0x36);
        opad[i] = static_cast<uint8_t>(key[i] ^ 0x5c);
    }
    SHA256_CTX inBase, outBase, ctx;
    SHA256_Init(&inBase);
    SHA256_Update(&inBase, ipad, 64);
    SHA256_Init(&outBase);
    SHA256_Update(&outBase, opad, 64);

    static const uint8_t one[4] = {0, 0, 0, 1};
    ctx = inBase;
    if (saltLen) SHA256_Update(&ctx, salt, saltLen);
    SHA256_Update(&ctx, one, 4);
    SHA256_Final(u, &ctx);
    ctx = outBase;
    SHA256_Update(&ctx, u, 32);
    SHA256_Final(u, &ctx);
    memcpy(t, u, 32);

    for (uint32_t iter = 1; iter < iterations; ++iter) {
        ctx = inBase;
        SHA256_Update(&ctx, u, 32);
        SHA256_Final(u, &ctx);
        ctx = outBase;
        SHA256_Update(&ctx, u, 32);
        SHA256_Final(u, &ctx);
        for (unsigned j = 0; j < 32; ++j) t[j] ^= u[j];
    }
    memcpy(out, t, kPasscodeHashBytes);

    passcodeWipe(key, sizeof(key));
    passcodeWipe(ipad, sizeof(ipad));
    passcodeWipe(opad, sizeof(opad));
    passcodeWipe(u, sizeof(u));
    passcodeWipe(t, sizeof(t));
    passcodeWipe(&inBase, sizeof(inBase));
    passcodeWipe(&outBase, sizeof(outBase));
    passcodeWipe(&ctx, sizeof(ctx));
}

bool passcodeCryptoSelfTest(void)
{
    // RFC 4231 test case 1: key = 20 x 0x0b, data = "Hi There".
    const uint8_t key[20] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                             0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
    const uint8_t data[8] = {'H', 'i', ' ', 'T', 'h', 'e', 'r', 'e'};
    const uint8_t expectHmac[32] = {
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
    };
    uint8_t mac[32];
    passcodeHmacSha256(key, sizeof(key), data, sizeof(data), mac);
    if (!passcodeCtEqual(mac, expectHmac, sizeof(mac))) return false;
    mac[31] ^= 1;
    if (passcodeCtEqual(mac, expectHmac, sizeof(mac))) return false;

    // RFC 7914 / PBKDF2-HMAC-SHA256 vector: P = "password", S = "salt", c = 2.
    const uint8_t pw[] = {'p', 'a', 's', 's', 'w', 'o', 'r', 'd'};
    const uint8_t salt[] = {'s', 'a', 'l', 't'};
    const uint8_t expectDk[32] = {
        0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0, 0x6d, 0xd0,
        0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf, 0xd6, 0xe2, 0xd8, 0x5a, 0x95, 0x47, 0x4c, 0x43,
    };
    uint8_t dk[32];
    passcodePbkdf2(pw, sizeof(pw), salt, sizeof(salt), 2, dk);
    const bool ok = passcodeCtEqual(dk, expectDk, sizeof(dk));
    passcodeWipe(dk, sizeof(dk));
    return ok;
}

bool passcodeIsClassAOrB(uint32_t keyclass)
{
    switch (keyclass % 32u) {
    case 1:  // NSFileProtectionComplete (Class A)
    case 2:  // NSFileProtectionCompleteUnlessOpen (Class B)
    case 6:  // kSecAttrAccessibleWhenUnlocked
    case 9:  // kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    case 12: // kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        return true;
    default:
        return false;
    }
}

bool passcodeIsClassC(uint32_t keyclass)
{
    switch (keyclass % 32u) {
    case 3:  // NSFileProtectionCompleteUntilFirstUserAuthentication (Class C)
    case 7:  // kSecAttrAccessibleAfterFirstUnlock
    case 10: // kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return true;
    default:
        return false;
    }
}

uint32_t passcodeBackoffSecondsLocked(uint64_t nowNs)
{
    if (gPasscode.backoff_until_ns <= nowNs) return 0;
    const uint64_t rem = gPasscode.backoff_until_ns - nowNs;
    const uint64_t sec = (rem + kNsecPerSec - 1) / kNsecPerSec;
    return sec > kPasscodeMaxBackoffSec ? kPasscodeMaxBackoffSec : static_cast<uint32_t>(sec);
}

uint32_t passcodeSlsLocked(void)
{
    if (!gPasscode.has_passcode) return kAksSlsNoPasscode;
    return gPasscode.locked ? kAksSlsLocked : kAksSlsUnlocked;
}

uint32_t passcodeLockBitsLocked(void)
{
    if (!gPasscode.has_passcode) return kKeybagStateNoPin | kKeybagStateUnlockedSinceBoot;
    uint32_t bits = gPasscode.unlocked_since_boot ? kKeybagStateUnlockedSinceBoot : 0u;
    if (gPasscode.locked) bits |= kKeybagStateLocked;
    return bits;
}

void passcodeRecordFailureLocked(uint64_t nowNs)
{
    ++gPasscode.failed_attempts;
    if (gPasscode.failed_attempts >= kPasscodeFreeFailures) {
        uint32_t shift = gPasscode.failed_attempts - kPasscodeFreeFailures;
        uint32_t delaySec = kPasscodeBaseBackoffSec;
        while (shift-- > 0 && delaySec < kPasscodeMaxBackoffSec) {
            delaySec *= 2;
        }
        if (delaySec > kPasscodeMaxBackoffSec) delaySec = kPasscodeMaxBackoffSec;
        gPasscode.backoff_until_ns = nowNs + static_cast<uint64_t>(delaySec) * kNsecPerSec;
    }
}

void passcodeSnapshot(uint32_t *ss, uint32_t *sls, uint32_t *sfa, uint32_t *sb)
{
    if (!oneios_aks_passcode_enabled() || !gPasscodeLock) {
        *ss = kKeybagStateUnlockedSinceBoot;
        *sls = kAksSlsNoPasscode;
        *sfa = 0;
        *sb = 0;
        return;
    }
    const uint64_t nowNs = aksPasscodeNowNs();
    IOLockLock(gPasscodeLock);
    *ss = passcodeLockBitsLocked();
    *sls = passcodeSlsLocked();
    *sfa = gPasscode.failed_attempts;
    *sb = passcodeBackoffSecondsLocked(nowNs);
    IOLockUnlock(gPasscodeLock);
}

bool keystorePasscodeUnwrapLocked(uint32_t keyclass)
{
    if (!oneios_aks_passcode_enabled()) return false;
    if (!gPasscodeLock) return true;
    IOLockLock(gPasscodeLock);
    const bool locked = gPasscode.has_passcode && gPasscode.locked;
    const bool firstUnlocked = gPasscode.unlocked_since_boot;
    IOLockUnlock(gPasscodeLock);
    if (!locked) return false;
    if (passcodeIsClassAOrB(keyclass)) return true;
    return !firstUnlocked && passcodeIsClassC(keyclass);
}

bool passcodeReadStruct(IOExternalMethodArguments *args, uint8_t *out, uint32_t cap, uint32_t *outLen)
{
    if (!args || !outLen) return false;
    if (args->structureInputDescriptor) {
        const IOByteCount given = args->structureInputDescriptor->getLength();
        if (given > cap) return false;
        if (given) {
            if (args->structureInputDescriptor->prepare() != kIOReturnSuccess) return false;
            const IOByteCount n = args->structureInputDescriptor->readBytes(0, out, given);
            args->structureInputDescriptor->complete();
            if (n != given) return false;
        }
        *outLen = static_cast<uint32_t>(given);
        return true;
    }
    if (args->structureInputSize > cap) return false;
    if (args->structureInputSize && !args->structureInput) return false;
    if (args->structureInputSize) memcpy(out, args->structureInput, args->structureInputSize);
    *outLen = args->structureInputSize;
    return true;
}

IOReturn passcodeWriteStructOut(IOExternalMethodArguments *args, const void *buf, uint32_t len)
{
    if (!args) return kIOReturnBadArgument;
    if (args->structureOutputDescriptor) {
        if (len > args->structureOutputDescriptor->getLength()) return kIOReturnNoSpace;
        if (len) {
            if (args->structureOutputDescriptor->prepare() != kIOReturnSuccess) return kAksError;
            const IOByteCount n = args->structureOutputDescriptor->writeBytes(0, buf, len);
            args->structureOutputDescriptor->complete();
            if (n != len) return kAksError;
        }
        args->structureOutputDescriptorSize = len;
        return kIOReturnSuccess;
    }
    if (!args->structureOutput || len > args->structureOutputSize) return kIOReturnNoSpace;
    memcpy(args->structureOutput, buf, len);
    args->structureOutputSize = len;
    return kIOReturnSuccess;
}

size_t passcodeDerInt(uint64_t value, uint8_t out[9])
{
    uint8_t raw[8];
    for (int i = 0; i < 8; ++i) raw[i] = static_cast<uint8_t>(value >> (56 - 8 * i));
    size_t start = 0;
    while (start < 7 && raw[start] == 0) ++start;
    size_t n = 0;
    if (raw[start] & 0x80) out[n++] = 0;
    while (start < 8) out[n++] = raw[start++];
    return n;
}

size_t passcodeEncodeDerState(uint8_t *out, size_t cap, uint32_t ss, uint32_t sls, uint32_t sb, uint32_t sfa)
{
    struct Entry {
        const char *key;
        uint64_t value;
    };
    const Entry entries[] = {
        {"ss", ss}, {"sls", sls}, {"sb", sb}, {"sfa", sfa}, {"sgs", 0},
        {"sas", 0}, {"sgpe", 0},  {"srcd", 0}, {"sms", 0},  {"bh", 0},
    };
    size_t total = 0;
    for (const auto &e : entries) {
        uint8_t iv[9];
        const size_t kl = strlen(e.key);
        const size_t il = passcodeDerInt(e.value, iv);
        total += 2 + (2 + kl) + (2 + il);
    }
    if (2 + (total >= 0x80 ? 2 : 1) + total > cap) return 0;
    size_t n = 0;
    out[n++] = 0x31;
    if (total < 0x80) {
        out[n++] = static_cast<uint8_t>(total);
    } else {
        out[n++] = 0x81;
        out[n++] = static_cast<uint8_t>(total);
    }
    for (const auto &e : entries) {
        uint8_t iv[9];
        const size_t kl = strlen(e.key);
        const size_t il = passcodeDerInt(e.value, iv);
        const size_t body = (2 + kl) + (2 + il);
        out[n++] = 0x30;
        out[n++] = static_cast<uint8_t>(body);
        out[n++] = 0x0c;
        out[n++] = static_cast<uint8_t>(kl);
        memcpy(out + n, e.key, kl);
        n += kl;
        out[n++] = 0x02;
        out[n++] = static_cast<uint8_t>(il);
        memcpy(out + n, iv, il);
        n += il;
    }
    return n;
}

bool passcodeReadRawSecretInput(uint32_t selector, IOExternalMethodArguments *args, uint8_t *secret, uint32_t *secretLen)
{
    if (!args || !args->scalarInput || !secret || !secretLen) return false;
    const uint32_t ns = args->scalarInputCount;
    if (selector == kAksSelUnlockBag) {
        if (ns < 1 || args->scalarInput[0] != kPasscodeSystemHandle) return false;
    } else if (ns < 1) {
        return false;
    }
    if (ns >= 3) {
        const uint64_t len64 = args->scalarInput[2];
        if (len64 > kPasscodeMaxBytes) return false;
        const uint32_t len = static_cast<uint32_t>(len64);
        if (len && aksPasscodeCopyIn(args->scalarInput[1], len, secret) != 0) return false;
        *secretLen = len;
        return true;
    }
    return passcodeReadStruct(args, secret, kPasscodeMaxBytes, secretLen);
}

void passcodeCaptureRawSecret16(uint32_t selector, IOExternalMethodArguments *args, uint8_t out16[16], bool *hasOut16)
{
    *hasOut16 = false;
    uint8_t tmp[kPasscodeMaxBytes];
    uint32_t tmpLen = 0;
    if (passcodeReadRawSecretInput(selector, args, tmp, &tmpLen) && tmpLen == 16u) {
        memcpy(out16, tmp, 16u);
        *hasOut16 = true;
    }
    passcodeWipe(tmp, sizeof(tmp));
}

bool passcodeReadSecretInput(uint32_t selector, IOExternalMethodArguments *args, uint8_t *secret, uint32_t *secretLen)
{
    if (!passcodeReadRawSecretInput(selector, args, secret, secretLen)) return false;
    return passcodeResolveSecret(secret, secretLen);
}

bool passcodeReadChangeInputs(IOExternalMethodArguments *args,
                              uint8_t *oldSecret, uint32_t *oldLen,
                              uint8_t *newSecret, uint32_t *newLen)
{
    if (!args || !args->scalarInput || args->scalarInputCount < 1) return false;
    if (args->scalarInput[0] != kPasscodeSystemHandle) return false;
    const uint32_t ns = args->scalarInputCount;
    if (ns >= 7) {
        const uint64_t oLen = args->scalarInput[4];
        const uint64_t nLen = args->scalarInput[6];
        if (oLen > kPasscodeMaxBytes || nLen > kPasscodeMaxBytes) return false;
        *oldLen = static_cast<uint32_t>(oLen);
        *newLen = static_cast<uint32_t>(nLen);
        if (*oldLen && aksPasscodeCopyIn(args->scalarInput[3], *oldLen, oldSecret) != 0) return false;
        if (*newLen && aksPasscodeCopyIn(args->scalarInput[5], *newLen, newSecret) != 0) return false;
        return passcodeResolveSecret(oldSecret, oldLen) && passcodeResolveSecret(newSecret, newLen);
    }

    uint8_t buf[2 * kPasscodeMaxBytes + 8];
    uint32_t total = 0;
    if (!passcodeReadStruct(args, buf, sizeof(buf), &total)) {
        passcodeWipe(buf, sizeof(buf));
        return false;
    }
    bool ok = false;
    if (ns == 3) {
        const uint64_t oLen = args->scalarInput[1];
        const uint64_t nLen = args->scalarInput[2];
        if (oLen <= kPasscodeMaxBytes && nLen <= kPasscodeMaxBytes && oLen + nLen == total) {
            *oldLen = static_cast<uint32_t>(oLen);
            *newLen = static_cast<uint32_t>(nLen);
            if (*oldLen) memcpy(oldSecret, buf, *oldLen);
            if (*newLen) memcpy(newSecret, buf + *oldLen, *newLen);
            ok = true;
        }
    } else if (ns == 2) {
        const uint64_t oLen = args->scalarInput[1];
        if (oLen <= total && oLen <= kPasscodeMaxBytes && (total - oLen) <= kPasscodeMaxBytes) {
            *oldLen = static_cast<uint32_t>(oLen);
            *newLen = total - *oldLen;
            if (*oldLen) memcpy(oldSecret, buf, *oldLen);
            if (*newLen) memcpy(newSecret, buf + *oldLen, *newLen);
            ok = true;
        }
    } else if (ns == 1 && total >= 8) {
        const uint32_t oLen = static_cast<uint32_t>(buf[0]) | (static_cast<uint32_t>(buf[1]) << 8) |
                              (static_cast<uint32_t>(buf[2]) << 16) | (static_cast<uint32_t>(buf[3]) << 24);
        if (oLen <= kPasscodeMaxBytes && 8 + oLen <= total) {
            const uint32_t off = 4 + oLen;
            const uint32_t nLen = static_cast<uint32_t>(buf[off]) | (static_cast<uint32_t>(buf[off + 1]) << 8) |
                                  (static_cast<uint32_t>(buf[off + 2]) << 16) |
                                  (static_cast<uint32_t>(buf[off + 3]) << 24);
            if (nLen <= kPasscodeMaxBytes && off + 4 + nLen == total) {
                *oldLen = oLen;
                *newLen = nLen;
                if (oLen) memcpy(oldSecret, buf + 4, oLen);
                if (nLen) memcpy(newSecret, buf + off + 4, nLen);
                ok = true;
            }
        }
    }
    if (ok && (!passcodeResolveSecret(oldSecret, oldLen) || !passcodeResolveSecret(newSecret, newLen))) {
        ok = false;
    }
    passcodeWipe(buf, sizeof(buf));
    return ok;
}

bool passcodeVerifyLocked(const uint8_t *secret, uint32_t secretLen, uint64_t nowNs, IOReturn *errOut)
{
    if (!gPasscode.has_passcode) {
        if (secretLen != 0) {
            *errOut = kAksBadPassword;
            return false;
        }
        return true;
    }
    if (passcodeBackoffSecondsLocked(nowNs) > 0) {
        *errOut = kAksBusy;
        return false;
    }
    uint8_t dk[kPasscodeHashBytes];
    passcodePbkdf2(secret, secretLen, gPasscode.salt, kPasscodeSaltBytes, kPasscodeIterations, dk);
    const bool match = passcodeCtEqual(dk, gPasscode.hash, kPasscodeHashBytes);
    passcodeWipe(dk, sizeof(dk));
    if (!match) {
        passcodeRecordFailureLocked(nowNs);
        *errOut = kAksBadPassword;
        return false;
    }
    return true;
}

bool passcodeInBackoff(void)
{
    if (!oneios_aks_passcode_enabled() || !gPasscodeLock) return false;
    const uint64_t nowNs = aksPasscodeNowNs();
    IOLockLock(gPasscodeLock);
    const bool busy = gPasscode.has_passcode && passcodeBackoffSecondsLocked(nowNs) > 0;
    IOLockUnlock(gPasscodeLock);
    return busy;
}

IOReturn passcodeCheckKbuf(const uint8_t *pw, uint32_t len, bool unlock)
{
    if (!oneios_aks_passcode_enabled()) return kAksNotPermitted;
    if (!gPasscodeLock) return kIOReturnNotReady;
    if (len > kPasscodeMaxBytes || (len > 0 && !pw)) return kIOReturnBadArgument;

    const uint64_t nowNs = aksPasscodeNowNs();
    IOLockLock(gPasscodeLock);
    if (!gPasscode.has_passcode) {
        if (len != 0) {
            IOLockUnlock(gPasscodeLock);
            return kAksBadPassword;
        }
        const bool firstUnlock = unlock && !gPasscode.unlocked_since_boot;
        if (unlock) {
            gPasscode.locked = false;
            gPasscode.unlocked_since_boot = true;
            ++gPasscode.epoch;
        }
        IOLockUnlock(gPasscodeLock);
        if (firstUnlock) {
            aksPasscodeNotify();
            aksPasscodeNotifyFirstUnlock();
        }
        return kIOReturnSuccess;
    }

    IOReturn authErr = kAksBadPassword;
    if (!passcodeVerifyLocked(pw, len, nowNs, &authErr)) {
        IOLockUnlock(gPasscodeLock);
        if (authErr == kAksBadPassword) aksPasscodeNotify();
        return authErr;
    }

    const bool wasFailures = gPasscode.failed_attempts != 0 || gPasscode.backoff_until_ns != 0;
    const bool firstUnlock = unlock && !gPasscode.unlocked_since_boot;
    const bool wasLocked = unlock && gPasscode.locked;
    gPasscode.failed_attempts = 0;
    gPasscode.backoff_until_ns = 0;
    if (unlock) {
        gPasscode.locked = false;
        gPasscode.unlocked_since_boot = true;
        ++gPasscode.epoch;
    }
    IOLockUnlock(gPasscodeLock);

    if (wasLocked || wasFailures || firstUnlock) aksPasscodeNotify();
    if (firstUnlock) aksPasscodeNotifyFirstUnlock();
    return kIOReturnSuccess;
}

IOReturn passcodeHandleLock(uint32_t selector, IOExternalMethodArguments *args)
{
    if (!args || args->scalarOutputCount != 0 || args->structureInputSize || args->structureInputDescriptor) {
        return kIOReturnBadArgument;
    }
    if (selector == kAksSelLockBag) {
        if (args->scalarInputCount > 2 || (args->scalarInputCount && (!args->scalarInput || args->scalarInput[0] != kPasscodeSystemHandle))) {
            return kIOReturnBadArgument;
        }
    } else if (args->scalarInputCount > 2) {
        return kIOReturnBadArgument;
    }

    bool changed = false;
    IOLockLock(gPasscodeLock);
    if (gPasscode.has_passcode) {
        if (!gPasscode.locked) changed = true;
        gPasscode.locked = true;
        ++gPasscode.epoch;
        passcodeWipe(gPasscode.master_key, sizeof(gPasscode.master_key));
    }
    IOLockUnlock(gPasscodeLock);
    if (changed) aksPasscodeNotify();
    return kIOReturnSuccess;
}

IOReturn passcodeHandleUnlock(uint32_t selector, IOExternalMethodArguments *args)
{
    if (!args || args->scalarOutputCount != 0) return kIOReturnBadArgument;
    uint8_t bioCtxId[16] = {};
    bool hasBioCtx = false;
    passcodeCaptureRawSecret16(selector, args, bioCtxId, &hasBioCtx);

    uint8_t secret[kPasscodeMaxBytes];
    uint32_t secretLen = 0;
    if (!passcodeReadSecretInput(selector, args, secret, &secretLen)) {
        passcodeWipe(secret, sizeof(secret));
        passcodeWipe(bioCtxId, sizeof(bioCtxId));
        return kIOReturnBadArgument;
    }

    const uint64_t nowNs = aksPasscodeNowNs();
    IOLockLock(gPasscodeLock);
    if (!gPasscode.has_passcode) {
        const bool firstUnlock = !gPasscode.unlocked_since_boot;
        gPasscode.locked = false;
        gPasscode.unlocked_since_boot = true;
        IOLockUnlock(gPasscodeLock);
        passcodeWipe(secret, sizeof(secret));
        passcodeWipe(bioCtxId, sizeof(bioCtxId));
        if (firstUnlock) {
            aksPasscodeNotify();
            aksPasscodeNotifyFirstUnlock();
        }
        return kIOReturnSuccess;
    }

    IOReturn authErr = kAksBadPassword;
    const bool wasInBackoff = passcodeBackoffSecondsLocked(nowNs) > 0;
    const bool bioUnlockOk = hasBioCtx && gPasscode.unlocked_since_boot && !wasInBackoff &&
                             acmContextHasFreshBiometry(bioCtxId, nowNs);
    if (!bioUnlockOk && !passcodeVerifyLocked(secret, secretLen, nowNs, &authErr)) {
        IOLockUnlock(gPasscodeLock);
        passcodeWipe(secret, sizeof(secret));
        passcodeWipe(bioCtxId, sizeof(bioCtxId));
        if (authErr == kAksBadPassword) aksPasscodeNotify();
        return authErr;
    }
    passcodeWipe(secret, sizeof(secret));
    passcodeWipe(bioCtxId, sizeof(bioCtxId));

    const bool needTeeOpen = gPasscode.master_sealed_valid && aksPasscodeTeeActive();
    uint8_t sealed[kPasscodeEnvelopeBytes];
    uint64_t snapEpoch = gPasscode.epoch;
    if (needTeeOpen) memcpy(sealed, gPasscode.sealed_master, sizeof(sealed));
    IOLockUnlock(gPasscodeLock);

    uint8_t openedMaster[kPasscodeMasterBytes] = {};
    uint32_t openedLen = 0;
    if (needTeeOpen) {
        const IOReturn rc = aksPasscodeTeeOpenMaster(sealed, sizeof(sealed), openedMaster, sizeof(openedMaster), &openedLen);
        passcodeWipe(sealed, sizeof(sealed));
        if (rc != kIOReturnSuccess || openedLen != kPasscodeMasterBytes) {
            passcodeWipe(openedMaster, sizeof(openedMaster));
            return kAksError;
        }
    }

    IOLockLock(gPasscodeLock);
    if (needTeeOpen && gPasscode.epoch != snapEpoch) {
        IOLockUnlock(gPasscodeLock);
        passcodeWipe(openedMaster, sizeof(openedMaster));
        return kAksBusy;
    }
    if (needTeeOpen) memcpy(gPasscode.master_key, openedMaster, sizeof(gPasscode.master_key));
    const bool firstUnlock = !gPasscode.unlocked_since_boot;
    gPasscode.failed_attempts = 0;
    gPasscode.backoff_until_ns = 0;
    gPasscode.locked = false;
    gPasscode.unlocked_since_boot = true;
    ++gPasscode.epoch;
    IOLockUnlock(gPasscodeLock);

    passcodeWipe(openedMaster, sizeof(openedMaster));
    aksPasscodeNotify();
    if (firstUnlock) aksPasscodeNotifyFirstUnlock();
    return kIOReturnSuccess;
}

IOReturn passcodeHandleChangeSecret(IOExternalMethodArguments *args)
{
    if (!args) return kIOReturnBadArgument;
    uint8_t oldSecret[kPasscodeMaxBytes], newSecret[kPasscodeMaxBytes];
    uint32_t oldLen = 0, newLen = 0;
    if (!passcodeReadChangeInputs(args, oldSecret, &oldLen, newSecret, &newLen)) {
        passcodeWipe(oldSecret, sizeof(oldSecret));
        passcodeWipe(newSecret, sizeof(newSecret));
        return kIOReturnBadArgument;
    }

    const uint64_t nowNs = aksPasscodeNowNs();
    IOLockLock(gPasscodeLock);
    const bool hadPasscode = gPasscode.has_passcode;
    IOReturn authErr = kAksBadPassword;
    if (!passcodeVerifyLocked(oldSecret, oldLen, nowNs, &authErr)) {
        IOLockUnlock(gPasscodeLock);
        passcodeWipe(oldSecret, sizeof(oldSecret));
        passcodeWipe(newSecret, sizeof(newSecret));
        if (hadPasscode && authErr == kAksBadPassword) aksPasscodeNotify();
        return authErr;
    }
    passcodeWipe(oldSecret, sizeof(oldSecret));

    uint8_t newSalt[kPasscodeSaltBytes] = {};
    uint8_t newHash[kPasscodeHashBytes] = {};
    uint8_t newMaster[kPasscodeMasterBytes] = {};
    uint8_t newSealed[kPasscodeEnvelopeBytes] = {};
    bool sealTee = false;
    bool openTee = false;
    uint8_t existingSealed[kPasscodeEnvelopeBytes] = {};
    const uint64_t snapEpoch = gPasscode.epoch;

    if (newLen > 0) {
        if (aksPasscodeTeeActive()) {
            if (!gPasscode.master_sealed_valid) {
                sealTee = true;
            } else if (gPasscode.locked) {
                openTee = true;
                memcpy(existingSealed, gPasscode.sealed_master, sizeof(existingSealed));
            }
        }
    }
    IOLockUnlock(gPasscodeLock);

    if (newLen > 0) {
        read_random(newSalt, sizeof(newSalt));
        passcodePbkdf2(newSecret, newLen, newSalt, sizeof(newSalt), kPasscodeIterations, newHash);
    }
    passcodeWipe(newSecret, sizeof(newSecret));

    if (sealTee) {
        read_random(newMaster, sizeof(newMaster));
        uint32_t envLen = 0;
        const IOReturn rc = aksPasscodeTeeSealMaster(newMaster, sizeof(newMaster), newSealed, sizeof(newSealed), &envLen);
        if (rc != kIOReturnSuccess || envLen != sizeof(newSealed)) {
            passcodeWipe(newSalt, sizeof(newSalt));
            passcodeWipe(newHash, sizeof(newHash));
            passcodeWipe(newMaster, sizeof(newMaster));
            passcodeWipe(newSealed, sizeof(newSealed));
            return kAksError;
        }
    } else if (openTee) {
        uint32_t openedLen = 0;
        const IOReturn rc = aksPasscodeTeeOpenMaster(existingSealed, sizeof(existingSealed), newMaster, sizeof(newMaster), &openedLen);
        passcodeWipe(existingSealed, sizeof(existingSealed));
        if (rc != kIOReturnSuccess || openedLen != sizeof(newMaster)) {
            passcodeWipe(newSalt, sizeof(newSalt));
            passcodeWipe(newHash, sizeof(newHash));
            passcodeWipe(newMaster, sizeof(newMaster));
            return kAksError;
        }
    }

    IOLockLock(gPasscodeLock);
    if (gPasscode.epoch != snapEpoch) {
        IOLockUnlock(gPasscodeLock);
        passcodeWipe(newSalt, sizeof(newSalt));
        passcodeWipe(newHash, sizeof(newHash));
        passcodeWipe(newMaster, sizeof(newMaster));
        passcodeWipe(newSealed, sizeof(newSealed));
        return kAksBusy;
    }

    const bool firstUnlock = !gPasscode.unlocked_since_boot;
    gPasscode.failed_attempts = 0;
    gPasscode.backoff_until_ns = 0;
    gPasscode.locked = false;
    gPasscode.unlocked_since_boot = true;
    ++gPasscode.epoch;

    if (newLen == 0) {
        gPasscode.has_passcode = false;
        gPasscode.master_sealed_valid = false;
        passcodeWipe(gPasscode.salt, sizeof(gPasscode.salt));
        passcodeWipe(gPasscode.hash, sizeof(gPasscode.hash));
        passcodeWipe(gPasscode.master_key, sizeof(gPasscode.master_key));
        passcodeWipe(gPasscode.sealed_master, sizeof(gPasscode.sealed_master));
    } else {
        gPasscode.has_passcode = true;
        memcpy(gPasscode.salt, newSalt, sizeof(newSalt));
        memcpy(gPasscode.hash, newHash, sizeof(newHash));
        if (sealTee) {
            memcpy(gPasscode.master_key, newMaster, sizeof(newMaster));
            memcpy(gPasscode.sealed_master, newSealed, sizeof(newSealed));
            gPasscode.master_sealed_valid = true;
        } else if (openTee) {
            memcpy(gPasscode.master_key, newMaster, sizeof(newMaster));
        }
    }
    IOLockUnlock(gPasscodeLock);

    passcodeWipe(newSalt, sizeof(newSalt));
    passcodeWipe(newHash, sizeof(newHash));
    passcodeWipe(newMaster, sizeof(newMaster));
    passcodeWipe(newSealed, sizeof(newSealed));

    if (args->scalarOutputCount >= 1 && args->scalarOutput) {
        // iOS 27 keybagd (KBChangeSystemNonSeSecret) rejects temporary bag handle 0.
        args->scalarOutput[0] = kPasscodeTempBagHandle;
        args->scalarOutputCount = 1;
    }
    aksPasscodeNotify();
    if (firstUnlock) aksPasscodeNotifyFirstUnlock();
    return kIOReturnSuccess;
}

IOReturn passcodeHandleVerifyPassword(IOExternalMethodArguments *args)
{
    if (!args) return kIOReturnBadArgument;
    args->scalarOutputCount = 0;

    uint8_t buf[kPasscodeMaxBytes + 16];
    uint32_t len = 0;
    if (!args->structureInputDescriptor && args->structureInputSize == 0 && args->scalarInputCount >= 4) {
        if (!args->scalarInput) return kIOReturnBadArgument;
        // aks_verify_password(_with_acm): scalars [handle, memento, uaddr, len, (with_acm)].
        const uint64_t uaddr = args->scalarInput[2];
        const uint64_t len64 = args->scalarInput[3];
        if (len64 < 8 || len64 > sizeof(buf) || uaddr == 0) return kIOReturnBadArgument;
        len = static_cast<uint32_t>(len64);
        if (aksPasscodeCopyIn(uaddr, len, buf) != 0) {
            passcodeWipe(buf, sizeof(buf));
            return kIOReturnBadArgument;
        }
    } else if (!passcodeReadStruct(args, buf, sizeof(buf), &len) || len < 8) {
        passcodeWipe(buf, sizeof(buf));
        return kIOReturnBadArgument;
    }

    uint32_t cnt = 0, ilen = 0;
    memcpy(&cnt, buf, 4);
    memcpy(&ilen, buf + 4, 4);
    if (cnt < 1 || ilen > len - 8 || ilen > kPasscodeMaxBytes) {
        passcodeWipe(buf, sizeof(buf));
        return kIOReturnBadArgument;
    }

    uint8_t secret[kPasscodeMaxBytes];
    uint32_t secretLen = ilen;
    if (secretLen) memcpy(secret, buf + 8, secretLen);
    passcodeWipe(buf, sizeof(buf));

    if (!passcodeResolveSecret(secret, &secretLen)) {
        passcodeWipe(secret, sizeof(secret));
        return kIOReturnBadArgument;
    }
    const IOReturn rc = passcodeCheckKbuf(secret, secretLen, false);
    passcodeWipe(secret, sizeof(secret));
    return rc;
}

bool passcodeStart(void)
{
    uint32_t requested = 0;
    if (!PE_parse_boot_argn("oneios-aks-passcode", &requested, sizeof(requested))) {
        requested = aksPasscodeDtEnabled() ? 1u : 0u;
    }
    oneios_aks_passcode = (requested == 1) ? 1u : 0u;
    if (!oneios_aks_passcode_enabled()) return true;
    if (!passcodeCryptoSelfTest()) return false;
    if (!gPasscodeLock) {
        gPasscodeLock = IOLockAlloc();
        if (!gPasscodeLock) return false;
    }
    IOLockLock(gPasscodeLock);
    passcodeWipe(&gPasscode, sizeof(gPasscode));
    gPasscode.unlocked_since_boot = true;
    IOLockUnlock(gPasscodeLock);
    return true;
}
} // namespace

// Gate checked before any argument dereference or passcode state access so off-default boots match stock.
extern "C" IOReturn oneios_keystore_passcode(uint32_t selector, IOExternalMethodArguments *args)
{
    if (!oneios_aks_passcode_enabled()) {
        if (selector == kAksSelChangeSecret) return kAksUnsupportedSel;
        if (!args) return kAksError;
        switch (selector) {
        case kAksSelLockState:
            if (args->scalarInputCount != 1 || args->scalarOutputCount != 1 || !args->scalarOutput) {
                return kIOReturnBadArgument;
            }
            args->scalarOutput[0] = kKeybagStateUnlockedSinceBoot;
            return kIOReturnSuccess;
        case kAksSelLockDevice:
        case kAksSelUnlockDevice:
        case kAksSelUnlockBag:
        case kAksSelLockBag:
        case kAksSelAssertHold:
        case kAksSelLockDeviceNow:
            args->scalarOutputCount = 0;
            return kIOReturnSuccess;
        case kAksSelDeviceState:
        case kAksSelExtendedDeviceState: {
            if (args->scalarInputCount > 1 || args->scalarOutputCount != 0) return kIOReturnBadArgument;
            uint8_t der[160];
            const size_t n = passcodeEncodeDerState(der, sizeof(der), kKeybagStateUnlockedSinceBoot,
                                                    native_aks_lock_state(), 0, 0);
            if (!n) return kIOReturnNoSpace;
            return passcodeWriteStructOut(args, der, static_cast<uint32_t>(n));
        }
        default:
            return kAksUnsupportedSel;
        }
    }

    if (!gPasscodeLock) return kIOReturnNotReady;
    if (!args) return kAksError;

    switch (selector) {
    case kAksSelLockState: {
        if (args->scalarInputCount != 1 || args->scalarOutputCount != 1 || !args->scalarOutput) {
            return kIOReturnBadArgument;
        }
        uint32_t ss, sls, sfa, sb;
        passcodeSnapshot(&ss, &sls, &sfa, &sb);
        args->scalarOutput[0] = ss;
        return kIOReturnSuccess;
    }
    case kAksSelDeviceState:
    case kAksSelExtendedDeviceState: {
        if (args->scalarInputCount > 1 || args->scalarOutputCount != 0) return kIOReturnBadArgument;
        uint32_t ss, sls, sfa, sb;
        passcodeSnapshot(&ss, &sls, &sfa, &sb);
        uint8_t der[160];
        const size_t n = passcodeEncodeDerState(der, sizeof(der), ss, sls, sb, sfa);
        if (!n) return kIOReturnNoSpace;
        return passcodeWriteStructOut(args, der, static_cast<uint32_t>(n));
    }
    case kAksSelLockBag:
    case kAksSelLockDevice:
    case kAksSelLockDeviceNow:
        return passcodeHandleLock(selector, args);
    case kAksSelUnlockBag:
    case kAksSelUnlockDevice:
        return passcodeHandleUnlock(selector, args);
    case kAksSelChangeSecret: {
        const IOReturn rc = passcodeHandleChangeSecret(args);
        if (rc != kIOReturnSuccess && args->scalarOutputCount >= 1 && args->scalarOutput) {
            args->scalarOutput[0] = 0;
        }
        return rc;
    }
    case kAksSelGeneration:
    case kAksSelChangeSecretEpilogue:
        for (uint32_t i = 0; i < args->scalarOutputCount && args->scalarOutput; ++i) {
            args->scalarOutput[i] = 0;
        }
        return kIOReturnSuccess;
    case kAksSelAssertHold: {
        IOLockLock(gPasscodeLock);
        const bool locked = gPasscode.has_passcode && gPasscode.locked;
        IOLockUnlock(gPasscodeLock);
        args->scalarOutputCount = 0;
        return locked ? kAksNotPermitted : kIOReturnSuccess;
    }
    case kAksSelGetBagUuid: {
        if (args->scalarInputCount > 2) return kIOReturnBadArgument;
        args->scalarOutputCount = 0;
        const IOByteCount outCap = args->structureOutputDescriptor
            ? args->structureOutputDescriptor->getLength()
            : args->structureOutputSize;
        if (outCap == 0) return kIOReturnSuccess;
        if (outCap < 8) return kIOReturnNoSpace;
        const uint32_t writeLen = (outCap >= sizeof(kPasscodeBagUuid)) ? static_cast<uint32_t>(sizeof(kPasscodeBagUuid)) : 8u;
        return passcodeWriteStructOut(args, kPasscodeBagUuid, writeLen);
    }
    case kAksSelVerifyPassword:
        return passcodeHandleVerifyPassword(args);
    default:
        return kAksUnsupportedSel;
    }
}
