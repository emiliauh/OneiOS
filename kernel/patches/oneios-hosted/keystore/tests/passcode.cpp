// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

using IOByteCount = uint64_t;
using IOReturn = int;
enum {
    kIOReturnSuccess = 0,
    kIOReturnBadArgument = (int)0xe00002c2,
    kIOReturnUnsupported = (int)0xe00002c7,
    kIOReturnNotReady = (int)0xe00002d8,
    kIOReturnNoSpace = (int)0xe00002db,
    kAksError = (int)0xe00002bc,
};

struct Descriptor {
    const uint8_t *inData = nullptr;
    IOByteCount inLen = 0;
    uint8_t *outData = nullptr;
    IOByteCount outCap = 0;
    mutable int prepared = 0;
    mutable int completed = 0;
    IOReturn prepare() const { ++prepared; return kIOReturnSuccess; }
    void complete() const { ++completed; }
    IOByteCount getLength() const { return outData ? outCap : inLen; }
    IOByteCount readBytes(IOByteCount off, void *dst, IOByteCount len) const
    {
        assert(prepared > completed);
        if (!inData || off + len > inLen) return 0;
        memcpy(dst, inData + off, len);
        return len;
    }
    IOByteCount writeBytes(IOByteCount off, const void *src, IOByteCount len)
    {
        assert(prepared > completed);
        if (!outData || off + len > outCap) return 0;
        memcpy(outData + off, src, len);
        return len;
    }
};

struct IOExternalMethodArguments {
    const uint64_t *scalarInput = nullptr;
    uint32_t scalarInputCount = 0;
    const void *structureInput = nullptr;
    uint32_t structureInputSize = 0;
    Descriptor *structureInputDescriptor = nullptr;
    uint64_t *scalarOutput = nullptr;
    uint32_t scalarOutputCount = 0;
    void *structureOutput = nullptr;
    uint32_t structureOutputSize = 0;
    Descriptor *structureOutputDescriptor = nullptr;
    uint32_t structureOutputDescriptorSize = 0;
};

struct IOLock {};
static IOLock gTestLock;
static IOLock *IOLockAlloc() { return &gTestLock; }
static void IOLockLock(IOLock *) {}
static void IOLockUnlock(IOLock *) {}

// Minimal standalone SHA-256 (FIPS 180-4) matching libkern/crypto/sha2.h for host tests.
struct SHA256_CTX {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
};
static void sha256Transform(SHA256_CTX *ctx, const uint8_t data[64])
{
    static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    };
    auto rotr = [](uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); };
    uint32_t m[64];
    for (int i = 0, j = 0; i < 16; ++i, j += 4) {
        m[i] = (static_cast<uint32_t>(data[j]) << 24) | (static_cast<uint32_t>(data[j + 1]) << 16) |
               (static_cast<uint32_t>(data[j + 2]) << 8) | static_cast<uint32_t>(data[j + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr(m[i - 15], 7) ^ rotr(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr(m[i - 2], 17) ^ rotr(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + m[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}
static void SHA256_Init(SHA256_CTX *ctx)
{
    ctx->datalen = 0; ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85; ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c; ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}
static void SHA256_Update(SHA256_CTX *ctx, const void *in, size_t len)
{
    const auto *data = static_cast<const uint8_t *>(in);
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256Transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}
static void SHA256_Final(uint8_t hash[32], SHA256_CTX *ctx)
{
    size_t i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0;
        sha256Transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += ctx->datalen * 8;
    for (int b = 0; b < 8; ++b) ctx->data[63 - b] = static_cast<uint8_t>(ctx->bitlen >> (b * 8));
    sha256Transform(ctx, ctx->data);
    for (int j = 0; j < 8; ++j) {
        hash[j * 4] = static_cast<uint8_t>(ctx->state[j] >> 24);
        hash[j * 4 + 1] = static_cast<uint8_t>(ctx->state[j] >> 16);
        hash[j * 4 + 2] = static_cast<uint8_t>(ctx->state[j] >> 8);
        hash[j * 4 + 3] = static_cast<uint8_t>(ctx->state[j]);
    }
}

static uint32_t gBootArgPasscode = 0;
static uint64_t gNowNs = 1000000000ULL;
static uint32_t gNotifyCount = 0;
static uint8_t gRandSeq = 1;
static bool gTeeActive = false;
static bool gTeeOpenShouldFail = false;
static unsigned gTeeSealCalls = 0;
static unsigned gTeeOpenCalls = 0;

static void PE_parse_boot_argn(const char *name, uint32_t *value, size_t)
{
    if (strcmp(name, "oneios-aks-passcode") == 0) *value = gBootArgPasscode;
}
static void read_random(void *buf, unsigned int bytes)
{
    auto *p = static_cast<uint8_t *>(buf);
    for (unsigned int i = 0; i < bytes; ++i) p[i] = gRandSeq++;
}
static uint32_t native_aks_lock_state(void) { return 3; }
static uint64_t aksPasscodeNowNs(void) { return gNowNs; }
static int aksPasscodeCopyIn(uint64_t uaddr, uint32_t len, uint8_t *out)
{
    if (!uaddr) return 14; // EFAULT
    memcpy(out, reinterpret_cast<const void *>(static_cast<uintptr_t>(uaddr)), len);
    return 0;
}
static void aksPasscodeNotify(void) { ++gNotifyCount; }
static bool aksPasscodeTeeActive(void) { return gTeeActive; }
static IOReturn aksPasscodeTeeSealMaster(const uint8_t *master, uint32_t masterLen,
                                         uint8_t *outEnv, uint32_t outCap, uint32_t *outLen)
{
    ++gTeeSealCalls;
    assert(masterLen == 32 && outCap >= 68);
    memset(outEnv, 0, 68);
    memcpy(outEnv, "OKS\x01", 4);
    outEnv[4] = 255;
    outEnv[6] = 32;
    for (unsigned i = 0; i < 32; ++i) outEnv[20 + i] = master[i] ^ 0xa7;
    *outLen = 68;
    return kIOReturnSuccess;
}
static IOReturn aksPasscodeTeeOpenMaster(const uint8_t *env, uint32_t envLen,
                                         uint8_t *outMaster, uint32_t outCap, uint32_t *outLen)
{
    ++gTeeOpenCalls;
    if (gTeeOpenShouldFail) return (IOReturn)0xe00002bc;
    assert(envLen == 68 && outCap >= 32 && memcmp(env, "OKS\x01", 4) == 0 && env[4] == 255);
    for (unsigned i = 0; i < 32; ++i) outMaster[i] = env[20 + i] ^ 0xa7;
    *outLen = 32;
    return kIOReturnSuccess;
}

#include "../OneiOSKeyStorePasscode.inc"

static uint32_t parseDerField(const uint8_t *der, size_t len, const char *key)
{
    assert(len >= 2 && der[0] == 0x31);
    size_t pos = 2;
    if (der[1] == 0x81) pos = 3;
    const size_t klen = strlen(key);
    while (pos + 4 < len) {
        assert(der[pos] == 0x30);
        const size_t slen = der[pos + 1];
        const size_t end = pos + 2 + slen;
        assert(end <= len);
        assert(der[pos + 2] == 0x0c);
        const size_t nlen = der[pos + 3];
        const size_t ipos = pos + 4 + nlen;
        assert(der[ipos] == 0x02);
        const size_t ilen = der[ipos + 1];
        if (nlen == klen && memcmp(der + pos + 4, key, klen) == 0) {
            uint32_t v = 0;
            for (size_t i = 0; i < ilen; ++i) v = (v << 8) | der[ipos + 2 + i];
            return v;
        }
        pos = end;
    }
    assert(false && "DER key missing");
    return 0;
}

static void checkDeviceState(uint32_t selector, uint32_t expectSs, uint32_t expectSls, uint32_t expectSb, uint32_t expectSfa)
{
    uint64_t in = 0;
    uint8_t der[160] = {};
    IOExternalMethodArguments args;
    args.scalarInput = &in;
    args.scalarInputCount = 1;
    args.structureOutput = der;
    args.structureOutputSize = sizeof(der);
    assert(oneios_keystore_passcode(selector, &args) == kIOReturnSuccess);
    assert(args.structureOutputSize > 0);
    assert(parseDerField(der, args.structureOutputSize, "ss") == expectSs);
    assert(parseDerField(der, args.structureOutputSize, "sls") == expectSls);
    assert(parseDerField(der, args.structureOutputSize, "sb") == expectSb);
    assert(parseDerField(der, args.structureOutputSize, "sfa") == expectSfa);
}

static uint32_t queryLockState(void)
{
    uint64_t in = 0, out = 0;
    IOExternalMethodArguments args;
    args.scalarInput = &in;
    args.scalarInputCount = 1;
    args.scalarOutput = &out;
    args.scalarOutputCount = 1;
    assert(oneios_keystore_passcode(kAksSelLockState, &args) == kIOReturnSuccess);
    return static_cast<uint32_t>(out);
}

static IOReturn changeSecretStruct(const char *oldStr, const char *newStr)
{
    const uint32_t oLen = static_cast<uint32_t>(strlen(oldStr));
    const uint32_t nLen = static_cast<uint32_t>(strlen(newStr));
    uint8_t buf[512];
    memcpy(buf, oldStr, oLen);
    memcpy(buf + oLen, newStr, nLen);
    uint64_t in[3] = {0, oLen, nLen};
    uint64_t out = 99;
    IOExternalMethodArguments args;
    args.scalarInput = in;
    args.scalarInputCount = 3;
    args.structureInput = buf;
    args.structureInputSize = oLen + nLen;
    args.scalarOutput = &out;
    args.scalarOutputCount = 1;
    return oneios_keystore_passcode(kAksSelChangeSecret, &args);
}

static IOReturn changeSecretUserPtrs(const char *oldStr, const char *newStr)
{
    const uint32_t oLen = static_cast<uint32_t>(strlen(oldStr));
    const uint32_t nLen = static_cast<uint32_t>(strlen(newStr));
    uint64_t in[7] = {
        0, 0, 0,
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(oldStr)), oLen,
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(newStr)), nLen,
    };
    uint64_t out = 99;
    IOExternalMethodArguments args;
    args.scalarInput = in;
    args.scalarInputCount = 7;
    args.scalarOutput = &out;
    args.scalarOutputCount = 1;
    return oneios_keystore_passcode(kAksSelChangeSecret, &args);
}

static IOReturn unlockBagStruct(const char *pw)
{
    uint64_t in = 0;
    IOExternalMethodArguments args;
    args.scalarInput = &in;
    args.scalarInputCount = 1;
    args.structureInput = pw;
    args.structureInputSize = static_cast<uint32_t>(strlen(pw));
    return oneios_keystore_passcode(kAksSelUnlockBag, &args);
}

static IOReturn unlockBagUserPtr(const char *pw)
{
    const uint32_t len = static_cast<uint32_t>(strlen(pw));
    uint64_t in[3] = {0, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pw)), len};
    IOExternalMethodArguments args;
    args.scalarInput = in;
    args.scalarInputCount = 3;
    return oneios_keystore_passcode(kAksSelUnlockBag, &args);
}

static IOReturn lockBag(void)
{
    uint64_t in = 0;
    IOExternalMethodArguments args;
    args.scalarInput = &in;
    args.scalarInputCount = 1;
    return oneios_keystore_passcode(kAksSelLockBag, &args);
}

static IOReturn assertHold(void)
{
    uint64_t in = 2;
    IOExternalMethodArguments args;
    args.scalarInput = &in;
    args.scalarInputCount = 1;
    return oneios_keystore_passcode(kAksSelAssertHold, &args);
}

int main()
{
    // 1. Default off-gate (oneios-aks-passcode = 0): checks gate BEFORE any dereference/state change.
    gBootArgPasscode = 0;
    assert(passcodeStart());
    assert(!oneios_aks_passcode_enabled());
    assert(oneios_keystore_passcode(kAksSelChangeSecret, nullptr) == kIOReturnUnsupported);
    assert(!keystorePasscodeUnwrapLocked(1) && !keystorePasscodeUnwrapLocked(2));
    assert(queryLockState() == kKeybagStateUnlockedSinceBoot);
    assert(lockBag() == kIOReturnSuccess);
    assert(unlockBagStruct("anything") == kIOReturnSuccess);
    assert(assertHold() == kIOReturnSuccess);
    checkDeviceState(kAksSelDeviceState, 4, 3, 0, 0);
    assert(gNotifyCount == 0);

    // 2. Opt-in passcode + TEE master key enabled (oneios-aks-passcode = 1).
    gBootArgPasscode = 1;
    gTeeActive = true;
    assert(passcodeStart());
    assert(oneios_aks_passcode_enabled());

    // Initial state: no passcode (sls=3, ss=0x6). Lock is a no-op until a passcode is set.
    assert(queryLockState() == (kKeybagStateNoPin | kKeybagStateUnlockedSinceBoot));
    checkDeviceState(kAksSelExtendedDeviceState, 0x6, 3, 0, 0);
    assert(lockBag() == kIOReturnSuccess);
    checkDeviceState(kAksSelDeviceState, 0x6, 3, 0, 0);
    assert(!keystorePasscodeUnwrapLocked(1) && !keystorePasscodeUnwrapLocked(2));

    // Set initial passcode via aks_change_secret (3 -> 0), sealing TEE master via OP_SEAL_MASTER.
    assert(changeSecretStruct("wrong", "123456") == kAksBadPassword); // non-empty old fails when none set
    assert(changeSecretStruct("", "123456") == kIOReturnSuccess);
    assert(gTeeSealCalls == 1 && gPasscode.master_sealed_valid);
    assert(gPasscode.master_key[0] != 0 || gPasscode.master_key[1] != 0);
    assert(queryLockState() == kKeybagStateUnlockedSinceBoot);
    checkDeviceState(kAksSelExtendedDeviceState, 0x4, 0, 0, 0);
    assert(assertHold() == kIOReturnSuccess);
    assert(gNotifyCount == 1);

    // Lock the keybag (0 -> 1): wipes in-memory master key, gates Class A/B unwraps & lock assertions.
    assert(lockBag() == kIOReturnSuccess);
    assert(queryLockState() == (kKeybagStateLocked | kKeybagStateUnlockedSinceBoot));
    checkDeviceState(kAksSelExtendedDeviceState, 0x5, 1, 0, 0);
    assert(assertHold() == kAksNoPermission);
    for (uint8_t b : gPasscode.master_key) assert(b == 0);

    // Class A (1, 6, 9, 12) and Class B (2) must be gated; Class C (3, 7, 10 AFU) and D (4, 8, 11) stay accessible.
    const uint32_t lockedClasses[] = {1u, 2u, 6u, 9u, 12u};
    const uint32_t unlockedClasses[] = {3u, 4u, 7u, 8u, 10u, 11u};
    for (uint32_t cls : lockedClasses) assert(keystorePasscodeUnwrapLocked(cls));
    for (uint32_t cls : unlockedClasses) assert(!keystorePasscodeUnwrapLocked(cls));

    // Wrong passcodes increment failed attempts; 5th failure triggers 60s retry backoff.
    assert(unlockBagStruct("12345") == kAksBadPassword);
    assert(unlockBagStruct("1234567") == kAksBadPassword);
    assert(unlockBagUserPtr("000000") == kAksBadPassword);
    assert(unlockBagStruct("") == kAksBadPassword);
    checkDeviceState(kAksSelExtendedDeviceState, 0x5, 1, 0, 4);
    assert(unlockBagStruct("999999") == kAksBadPassword);
    checkDeviceState(kAksSelExtendedDeviceState, 0x5, 1, 60, 5);

    // Even the right passcode is rejected during backoff cooldown.
    gNowNs += 59ULL * kNsecPerSec;
    assert(unlockBagStruct("123456") == kAksBusy);
    checkDeviceState(kAksSelExtendedDeviceState, 0x5, 1, 1, 5);
    assert(keystorePasscodeUnwrapLocked(1));

    // Advance past backoff cooldown: simulated OP_OPEN_MASTER failure stays locked.
    gNowNs += 1ULL * kNsecPerSec;
    checkDeviceState(kAksSelExtendedDeviceState, 0x5, 1, 0, 5);
    gTeeOpenShouldFail = true;
    assert(unlockBagUserPtr("123456") != kIOReturnSuccess);
    assert(gTeeOpenCalls == 1 && gPasscode.locked);
    gTeeOpenShouldFail = false;

    // Valid unlock after backoff restores master key, transitions 1 -> 0, clears failures, lifts gating.
    assert(unlockBagUserPtr("123456") == kIOReturnSuccess);
    assert(gTeeOpenCalls == 2);
    assert(queryLockState() == kKeybagStateUnlockedSinceBoot);
    checkDeviceState(kAksSelExtendedDeviceState, 0x4, 0, 0, 0);
    assert(assertHold() == kIOReturnSuccess);
    for (uint32_t cls : lockedClasses) assert(!keystorePasscodeUnwrapLocked(cls));

    // Change passcode via user-pointer ABI (ns >= 7) and length-prefixed struct ABI (ns == 1).
    assert(changeSecretUserPtrs("wrong", "654321") == kAksBadPassword);
    assert(changeSecretUserPtrs("123456", "654321") == kIOReturnSuccess);
    {
        // Verify non-zero temp handle (0x51) output for iOS 27 keybagd + epilogue/generation selectors + Descriptor prepare/complete.
        uint8_t lp[4 + 6 + 4 + 6] = {};
        lp[0] = 6; memcpy(lp + 4, "654321", 6);
        lp[10] = 6; memcpy(lp + 14, "654321", 6);
        Descriptor inDesc;
        inDesc.inData = lp;
        inDesc.inLen = sizeof(lp);
        uint64_t in = 0, out = 0;
        IOExternalMethodArguments args;
        args.scalarInput = &in;
        args.scalarInputCount = 1;
        args.structureInputDescriptor = &inDesc;
        args.scalarOutput = &out;
        args.scalarOutputCount = 1;
        assert(oneios_keystore_passcode(kAksSelChangeSecret, &args) == kIOReturnSuccess);
        assert(out == kPasscodeTempBagHandle && inDesc.prepared == 1 && inDesc.completed == 1);

        uint64_t epOut = 77;
        IOExternalMethodArguments ep;
        ep.scalarOutput = &epOut;
        ep.scalarOutputCount = 1;
        assert(oneios_keystore_passcode(kAksSelChangeSecretEpilogue, &ep) == kIOReturnSuccess && epOut == 0);
        epOut = 77;
        assert(oneios_keystore_passcode(kAksSelGeneration, &ep) == kIOReturnSuccess && epOut == 0);

        uint8_t derOut[160] = {};
        Descriptor outDesc;
        outDesc.outData = derOut;
        outDesc.outCap = sizeof(derOut);
        IOExternalMethodArguments st;
        st.scalarInput = &in;
        st.scalarInputCount = 1;
        st.structureOutputDescriptor = &outDesc;
        assert(oneios_keystore_passcode(kAksSelExtendedDeviceState, &st) == kIOReturnSuccess);
        assert(outDesc.prepared == 1 && outDesc.completed == 1 && st.structureOutputDescriptorSize > 0);
        assert(parseDerField(derOut, st.structureOutputDescriptorSize, "sls") == 0);
    }
    assert(lockBag() == kIOReturnSuccess);
    assert(unlockBagStruct("123456") == kAksBadPassword);
    assert(unlockBagStruct("654321") == kIOReturnSuccess);

    // Test length-prefixed struct form (ns == 1) to clear passcode (0 -> 3).
    {
        const char *oldPw = "654321";
        uint8_t lp[4 + 6 + 4] = {};
        lp[0] = 6;
        memcpy(lp + 4, oldPw, 6);
        uint64_t in = 0;
        IOExternalMethodArguments args;
        args.scalarInput = &in;
        args.scalarInputCount = 1;
        args.structureInput = lp;
        args.structureInputSize = sizeof(lp);
        assert(oneios_keystore_passcode(kAksSelChangeSecret, &args) == kIOReturnSuccess);
    }
    checkDeviceState(kAksSelExtendedDeviceState, 0x6, 3, 0, 0);
    assert(!gPasscode.has_passcode && !gPasscode.master_sealed_valid);
    for (uint8_t b : gPasscode.master_key) assert(b == 0);

    // Test exponential backoff escalation up to cap (900s) and clear.
    assert(changeSecretStruct("", "alpha") == kIOReturnSuccess);
    assert(lockBag() == kIOReturnSuccess);
    for (int i = 0; i < 4; ++i) assert(unlockBagStruct("bad") == kAksBadPassword);
    assert(unlockBagStruct("bad") == kAksBadPassword); // 5 -> 60s
    checkDeviceState(kAksSelDeviceState, 0x5, 1, 60, 5);
    gNowNs += 60ULL * kNsecPerSec;
    assert(unlockBagStruct("bad") == kAksBadPassword); // 6 -> 120s
    checkDeviceState(kAksSelDeviceState, 0x5, 1, 120, 6);
    gNowNs += 120ULL * kNsecPerSec;
    assert(unlockBagStruct("bad") == kAksBadPassword); // 7 -> 240s
    checkDeviceState(kAksSelDeviceState, 0x5, 1, 240, 7);
    gNowNs += 240ULL * kNsecPerSec;
    assert(unlockBagStruct("bad") == kAksBadPassword); // 8 -> 480s
    checkDeviceState(kAksSelDeviceState, 0x5, 1, 480, 8);
    gNowNs += 480ULL * kNsecPerSec;
    assert(unlockBagStruct("bad") == kAksBadPassword); // 9 -> 900s cap
    checkDeviceState(kAksSelDeviceState, 0x5, 1, 900, 9);
    gNowNs += 900ULL * kNsecPerSec;
    assert(unlockBagStruct("bad") == kAksBadPassword); // 10 -> still 900s cap
    checkDeviceState(kAksSelDeviceState, 0x5, 1, 900, 10);
    gNowNs += 900ULL * kNsecPerSec;
    assert(unlockBagStruct("alpha") == kIOReturnSuccess);
    checkDeviceState(kAksSelDeviceState, 0x4, 0, 0, 0);

    return 0;
}
