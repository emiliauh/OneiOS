// SPDX-License-Identifier: BSD-2-Clause-Patent
#define ONEIOS_HOST_TEST 1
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
    kIOReturnNoMemory = (int)0xe00002bd,
    kIOReturnNotPermitted = (int)0xe00002e2,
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
static bool gBootArgPasscodePresent = true;
static bool gDtPasscode = false;
static uint64_t gNowNs = 1000000000ULL;
static uint32_t gNotifyCount = 0;
static uint32_t gFirstUnlockNotifyCount = 0;
static uint8_t gRandSeq = 1;
static bool gTeeActive = false;
static bool gTeeOpenShouldFail = false;
static unsigned gTeeSealCalls = 0;
static unsigned gTeeOpenCalls = 0;

static bool PE_parse_boot_argn(const char *name, uint32_t *value, size_t)
{
    if (strcmp(name, "oneios-aks-passcode") == 0 && gBootArgPasscodePresent) {
        *value = gBootArgPasscode;
        return true;
    }
    return false;
}
static bool aksPasscodeDtEnabled(void) { return gDtPasscode; }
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
static void aksPasscodeNotifyFirstUnlock(void) { ++gFirstUnlockNotifyCount; }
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
#include "../OneiOSCredentialManager.inc"
#include "../OneiOSKeyStoreMigration.inc"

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

static IOReturn acmCallCmd(uint8_t cmd, const uint8_t *payload, uint32_t payloadLen,
                           uint8_t *out, uint32_t outCap, uint32_t *outLen, bool viaDescriptor)
{
    uint8_t req[512] = {};
    assert(kAcmHdrBytes + payloadLen <= sizeof(req));
    acmPut32(req, kAcmMagic);
    req[4] = cmd;
    IOExternalMethodArguments args;
    Descriptor inDesc, outDesc;
    if (viaDescriptor) {
        inDesc.inData = req;
        inDesc.inLen = kAcmHdrBytes + payloadLen;
        args.structureInputDescriptor = &inDesc;
        if (out && outCap) {
            outDesc.outData = out;
            outDesc.outCap = outCap;
            args.structureOutputDescriptor = &outDesc;
        }
    } else {
        args.structureInput = req;
        args.structureInputSize = kAcmHdrBytes + payloadLen;
        args.structureOutput = out;
        args.structureOutputSize = outCap;
    }
    if (payloadLen && payload) memcpy(req + kAcmHdrBytes, payload, payloadLen);
    const IOReturn rc = acmDispatchExternalMethod(0, &args, nullptr);
    if (viaDescriptor) {
        assert(inDesc.prepared == 1 && inDesc.completed == 1);
        if (out && outCap && rc == kIOReturnSuccess && args.structureOutputDescriptorSize > 0) {
            assert(outDesc.prepared == 1 && outDesc.completed == 1);
        }
        if (outLen) *outLen = args.structureOutputDescriptorSize;
    } else {
        if (outLen) *outLen = args.structureOutputSize;
    }
    return rc;
}

static void acmWrapMode2(const uint8_t key13[32], const uint8_t *salt, uint32_t saltLen,
                         const uint8_t iv[16], const uint8_t *pt, uint32_t ptLen,
                         uint8_t *outBlob, uint32_t *outLen)
{
    static const uint8_t kInfo[] = "acm_transport";
    uint8_t derived[32];
    assert(acmHkdfSha256(key13, 32, salt, saltLen, kInfo, sizeof(kInfo) - 1, derived, sizeof(derived)));
    outBlob[0] = 2;
    memcpy(outBlob + 1, iv, 16);
    assert(acmGcmEncrypt(derived, iv, 16, nullptr, 0, pt, ptLen, outBlob + 17, outBlob + 17 + ptLen));
    *outLen = 33 + ptLen;
}

static IOReturn verifyPasswordUserPacked(const uint8_t *item, uint32_t itemLen, uint64_t withAcm)
{
    uint8_t packed[kPasscodeMaxBytes + 16] = {};
    assert(8 + itemLen <= sizeof(packed));
    acmPut32(packed, 1u);
    acmPut32(packed + 4, itemLen);
    if (itemLen) memcpy(packed + 8, item, itemLen);
    uint64_t in[5] = {
        0, 0,
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(packed)),
        8 + itemLen,
        withAcm,
    };
    IOExternalMethodArguments args;
    args.scalarInput = in;
    args.scalarInputCount = 5;
    return oneios_keystore_passcode(kAksSelVerifyPassword, &args);
}

static IOReturn changeSecret11(const uint8_t *oldBuf, uint32_t oldLen,
                               const uint8_t *newBuf, uint32_t newLen, uint64_t *outHandle)
{
    uint64_t in[11] = {
        0, 0, 0,
        oldBuf ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(oldBuf)) : 0, oldLen,
        newBuf ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(newBuf)) : 0, newLen,
        0, 0, 0, 0,
    };
    uint64_t out = 0;
    IOExternalMethodArguments args;
    args.scalarInput = in;
    args.scalarInputCount = 11;
    args.scalarOutput = &out;
    args.scalarOutputCount = 1;
    const IOReturn rc = oneios_keystore_passcode(kAksSelChangeSecret, &args);
    if (outHandle) *outHandle = out;
    return rc;
}

static void testCryptoVectors(void)
{
    // RFC 5869 HKDF-SHA256 Test Case 2 (80B IKM, 80B salt, 80B info -> 82B OKM).
    uint8_t ikm2[80], salt2[80], info2[80], okm2[82];
    for (unsigned i = 0; i < 80; ++i) {
        ikm2[i] = static_cast<uint8_t>(i);
        salt2[i] = static_cast<uint8_t>(0x60 + i);
        info2[i] = static_cast<uint8_t>(0xb0 + i);
    }
    static const uint8_t kExpectOkm2[82] = {
        0xb1,0x1e,0x39,0x8d,0xc8,0x03,0x27,0xa1,0xc8,0xe7,0xf7,0x8c,0x59,0x6a,0x49,0x34,
        0x4f,0x01,0x2e,0xda,0x2d,0x4e,0xfa,0xd8,0xa0,0x50,0xcc,0x4c,0x19,0xaf,0xa9,0x7c,
        0x59,0x04,0x5a,0x99,0xca,0xc7,0x82,0x72,0x71,0xcb,0x41,0xc6,0x5e,0x59,0x0e,0x09,
        0xda,0x32,0x75,0x60,0x0c,0x2f,0x09,0xb8,0x36,0x77,0x93,0xa9,0xac,0xa3,0xdb,0x71,
        0xcc,0x30,0xc5,0x81,0x79,0xec,0x3e,0x87,0xc1,0x4c,0x01,0xd5,0xc1,0xf3,0x43,0x4f,
        0x1d,0x87,
    };
    assert(acmHkdfSha256(ikm2, sizeof(ikm2), salt2, sizeof(salt2), info2, sizeof(info2), okm2, sizeof(okm2)));
    assert(memcmp(okm2, kExpectOkm2, sizeof(kExpectOkm2)) == 0);

    // RFC 5869 HKDF-SHA256 Test Case 3 (zero-length salt & info).
    uint8_t ikm3[22], okm3[42];
    memset(ikm3, 0x0b, sizeof(ikm3));
    static const uint8_t kExpectOkm3[42] = {
        0x8d,0xa4,0xe7,0x75,0xa5,0x63,0xc1,0x8f,0x71,0x5f,0x80,0x2a,0x06,0x3c,0x5a,0x31,
        0xb8,0xa1,0x1f,0x5c,0x5e,0xe1,0x87,0x9e,0xc3,0x45,0x4e,0x5f,0x3c,0x73,0x8d,0x2d,
        0x9d,0x20,0x13,0x95,0xfa,0xa4,0xb6,0x1a,0x96,0xc8,
    };
    assert(acmHkdfSha256(ikm3, sizeof(ikm3), nullptr, 0, nullptr, 0, okm3, sizeof(okm3)));
    assert(memcmp(okm3, kExpectOkm3, sizeof(kExpectOkm3)) == 0);

    // NIST SP 800-38D AES-256-GCM Test Case 13 (0-byte PT, 0-byte AAD).
    static const uint8_t kZKey[32] = {}, kZIv[12] = {};
    static const uint8_t kExpectTag13[16] = {
        0x53,0x0f,0x8a,0xfb,0xc7,0x45,0x36,0xb9,0xa9,0x63,0xb4,0xf1,0xc4,0xcb,0x73,0x8b,
    };
    uint8_t tag13[16];
    assert(acmGcmEncrypt(kZKey, kZIv, sizeof(kZIv), nullptr, 0, nullptr, 0, nullptr, tag13));
    assert(memcmp(tag13, kExpectTag13, sizeof(tag13)) == 0);
    assert(acmGcmDecrypt(kZKey, kZIv, sizeof(kZIv), nullptr, 0, nullptr, 0, tag13, nullptr));

    // NIST SP 800-38D AES-256-GCM Test Case 16 (60B PT, 20B AAD, 12B IV).
    static const uint8_t kKey16[32] = {
        0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08,
        0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08,
    };
    static const uint8_t kIv16[12] = {0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,0xde,0xca,0xf8,0x88};
    static const uint8_t kAad16[20] = {
        0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,
        0xab,0xad,0xda,0xd2,
    };
    static const uint8_t kPt16[60] = {
        0xd9,0x31,0x32,0x25,0xf8,0x84,0x06,0xe5,0xa5,0x59,0x09,0xc5,0xaf,0xf5,0x26,0x9a,
        0x86,0xa7,0xa9,0x53,0x15,0x34,0xf7,0xda,0x2e,0x4c,0x30,0x3d,0x8a,0x31,0x8a,0x72,
        0x1c,0x3c,0x0c,0x95,0x95,0x68,0x09,0x53,0x2f,0xcf,0x0e,0x24,0x49,0xa6,0xb5,0x25,
        0xb1,0x6a,0xed,0xf5,0xaa,0x0d,0xe6,0x57,0xba,0x63,0x7b,0x39,
    };
    static const uint8_t kExpectCt16[60] = {
        0x52,0x2d,0xc1,0xf0,0x99,0x56,0x7d,0x07,0xf4,0x7f,0x37,0xa3,0x2a,0x84,0x42,0x7d,
        0x64,0x3a,0x8c,0xdc,0xbf,0xe5,0xc0,0xc9,0x75,0x98,0xa2,0xbd,0x25,0x55,0xd1,0xaa,
        0x8c,0xb0,0x8e,0x48,0x59,0x0d,0xbb,0x3d,0xa7,0xb0,0x8b,0x10,0x56,0x82,0x88,0x38,
        0xc5,0xf6,0x1e,0x63,0x93,0xba,0x7a,0x0a,0xbc,0xc9,0xf6,0x62,
    };
    static const uint8_t kExpectTag16[16] = {
        0x76,0xfc,0x6e,0xce,0x0f,0x4e,0x17,0x68,0xcd,0xdf,0x88,0x53,0xbb,0x2d,0x55,0x1b,
    };
    uint8_t ct16[60], pt16[60], tag16[16];
    assert(acmGcmEncrypt(kKey16, kIv16, sizeof(kIv16), kAad16, sizeof(kAad16), kPt16, sizeof(kPt16), ct16, tag16));
    assert(memcmp(ct16, kExpectCt16, sizeof(ct16)) == 0);
    assert(memcmp(tag16, kExpectTag16, sizeof(tag16)) == 0);
    assert(acmGcmDecrypt(kKey16, kIv16, sizeof(kIv16), kAad16, sizeof(kAad16), ct16, sizeof(ct16), tag16, pt16));
    assert(memcmp(pt16, kPt16, sizeof(pt16)) == 0);
    ct16[10] ^= 0x80;
    assert(!acmGcmDecrypt(kKey16, kIv16, sizeof(kIv16), kAad16, sizeof(kAad16), ct16, sizeof(ct16), tag16, pt16));
}

static void testAcmAndAks27(void)
{
    testCryptoVectors();

    // 1. Verify DT /chosen/xnuhost/aks-passcode=1 gate & boot-arg override (=0 wins).
    gBootArgPasscodePresent = false;
    gDtPasscode = true;
    assert(passcodeStart() && oneios_aks_passcode_enabled());
    assert(acmInitState());

    gBootArgPasscodePresent = true;
    gBootArgPasscode = 0;
    gDtPasscode = true;
    assert(passcodeStart() && !oneios_aks_passcode_enabled());
    // Off-gate ACM must reject BEFORE touching caller descriptors/args, and sel 31/42 return unsupported.
    assert(acmDispatchExternalMethod(0, nullptr, nullptr) == kIOReturnNotPermitted);
    {
        Descriptor badIn;
        Descriptor badOut;
        IOExternalMethodArguments args;
        args.structureInputDescriptor = &badIn;
        assert(acmDispatchExternalMethod(0, &args, nullptr) == kIOReturnNotPermitted);
        assert(badIn.prepared == 0);
        uint32_t platLen = 64, platCmd = 99;
        assert(acmDispatchPlatformCommand("performCommandV3", &badIn, &badOut, &platLen, &platCmd) == kAksNotPermitted);
        assert(badIn.prepared == 0 && badOut.prepared == 0 && platCmd == 0);
        uint8_t probe[16] = {1};
        uint32_t probeLen = 16;
        assert(!oneios_acm_resolve_secret(probe, &probeLen, sizeof(probe)));
        assert(probeLen == 16);
        assert(!oneios_acm_arm_biometry(probe));
        assert(!oneios_acm_arm_biometry(nullptr));
        assert(oneios_keystore_passcode(kAksSelGetBagUuid, &args) == kIOReturnUnsupported);
        assert(oneios_keystore_passcode(kAksSelVerifyPassword, &args) == kIOReturnUnsupported);
    }

    // Re-enable via DT without boot-arg for iOS 27 ACM + AKS flow.
    gBootArgPasscodePresent = false;
    gDtPasscode = true;
    assert(passcodeStart() && oneios_aks_passcode_enabled());
    assert(acmInitState());
    gNotifyCount = 0;
    gFirstUnlockNotifyCount = 0;

    // 2. Simulated persistent gClassKey-derived item before any passcode is set.
    uint8_t class1RootKey[32];
    for (unsigned i = 0; i < 32; ++i) class1RootKey[i] = static_cast<uint8_t>(0x31u + i);
    const uint8_t itemPlain[16] = {'k','e','y','c','h','a','i','n','-','i','t','e','m','0','0','1'};
    const uint8_t itemIv[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
    uint8_t itemCt[16], itemTag[16], itemOut[16];
    assert(acmGcmEncrypt(class1RootKey, itemIv, sizeof(itemIv), nullptr, 0, itemPlain, sizeof(itemPlain), itemCt, itemTag));

    // 3. ACM user client selectors 1, 2, 3 and DRCS ContextCreate / Create2 / ExternalForm / Env / SEPControl.
    uint64_t selOut = 99;
    IOExternalMethodArguments selArgs;
    selArgs.scalarOutput = &selOut;
    selArgs.scalarOutputCount = 1;
    assert(acmDispatchExternalMethod(1, &selArgs, nullptr) == kIOReturnSuccess && selOut == 0);
    selOut = 99;
    assert(acmDispatchExternalMethod(2, &selArgs, nullptr) == kIOReturnSuccess && selOut == 0);
    assert(acmDispatchExternalMethod(3, &selArgs, nullptr) == kIOReturnUnsupported);

    uint8_t ctx1[21] = {}, ctx2[21] = {}, ctxOpt[21] = {}, ctx17[17] = {}, out[600] = {};
    uint32_t olen = 0;
    assert(acmCallCmd(kAcmCmdContextCreate2, nullptr, 0, out, 16, &olen, false) == kAcmErr);
    assert(acmCallCmd(kAcmCmdContextCreate2, nullptr, 0, out, 20, &olen, false) == kAcmErr);
    assert(acmCallCmd(kAcmCmdContextCreate2, nullptr, 0, ctx17, sizeof(ctx17), &olen, false) == kIOReturnSuccess);
    assert(olen == 17 && (ctx17[0] & 1) == 1);
    assert(acmCallCmd(kAcmCmdContextCreate2, nullptr, 0, ctxOpt, sizeof(ctxOpt), &olen, false) == kIOReturnSuccess);
    assert(olen == kAcmHandleWithPayloadBytes && (ctxOpt[0] & 1) == 1 && ctxOpt[16] == 0);
    assert(acmLe32(ctxOpt + 17) != 0);
    uint8_t createFlags[4] = {1, 0, 0, 0};
    assert(acmCallCmd(kAcmCmdContextCreate2, createFlags, sizeof(createFlags), out, sizeof(out), &olen, true) == kIOReturnSuccess);
    assert(olen == kAcmHandleWithPayloadBytes && out[16] == 0 && acmLe32(out + 17) != acmLe32(ctxOpt + 17));
    assert(memcmp(ctxOpt, out, 16) != 0);
    assert(acmCallCmd(kAcmCmdContextCreateTracked, createFlags, sizeof(createFlags), out, 20, &olen, false) == kAcmErr);
    assert(acmCallCmd(kAcmCmdContextCreateTracked, createFlags, sizeof(createFlags), ctx2, sizeof(ctx2), &olen, false) == kIOReturnSuccess);
    assert(olen == kAcmHandleWithPayloadBytes && ctx2[16] == 0 && acmLe32(ctx2 + 17) != 0);
    assert(acmCallCmd(kAcmCmdContextGetExternalForm, out, 16, ctx1, 0, &olen, false) == kIOReturnSuccess);
    assert(acmCallCmd(kAcmCmdContextDelete, out, 16, ctx1, 0, &olen, false) == kIOReturnSuccess);
    assert(acmCallCmd(kAcmCmdContextDelete, ctxOpt, 16, ctx1, 0, &olen, false) == kIOReturnSuccess);
    assert(acmCallCmd(kAcmCmdContextDelete, ctx17, 16, ctx1, 0, &olen, false) == kIOReturnSuccess);
    assert(acmCallCmd(kAcmCmdContextDelete, ctx2, 16, ctx1, 0, &olen, false) == kIOReturnSuccess);

    assert(acmCallCmd(kAcmCmdContextCreate, nullptr, 0, ctx1, sizeof(ctx1), &olen, true) == kIOReturnSuccess);
    assert(olen == 17 && (ctx1[0] & 1) == 1);
    assert(acmCallCmd(kAcmCmdContextCreate, nullptr, 0, ctx2, sizeof(ctx2), &olen, false) == kIOReturnSuccess);
    assert(olen == 17 && memcmp(ctx1, ctx2, 16) != 0);

    assert(acmCallCmd(kAcmCmdContextGetExternalForm, ctx1, 16, out, 0, &olen, true) == kIOReturnSuccess);
    uint8_t badId[16] = {0x99, 0x88};
    assert(acmCallCmd(kAcmCmdContextGetExternalForm, badId, 16, out, 0, &olen, false) == kAcmNotFound);
    assert(acmCallCmd(kAcmCmdContextCreateWithExternalForm, ctx1, 16, out, 5, &olen, false) == kIOReturnSuccess && olen == 5);
    assert(acmCallCmd(kAcmCmdContextCreateWithExternalForm2, ctx2, 16, out, 9, &olen, true) == kIOReturnSuccess && olen == 9);
    assert(acmCallCmd(kAcmCmdContextCreateWithExternalForm2, badId, 16, out, 9, &olen, false) == kAcmErr);

    // Env var 0x45 (context pool), Set/Get custom var, malformed <4B -> -3, and unknown var -> -7.
    uint8_t varReq[12] = {};
    assert(acmCallCmd(kAcmCmdGetEnvironmentVariable, varReq, 2, out, 26, &olen, false) == kAcmErr);
    acmPut32(varReq, 0x45u);
    assert(acmCallCmd(kAcmCmdGetEnvironmentVariable, varReq, 4, out, 25, &olen, false) == kAcmErr);
    assert(acmCallCmd(kAcmCmdGetEnvironmentVariable, varReq, 4, out, 26, &olen, false) == kIOReturnSuccess && olen == 26);
    assert(out[0] == kAcmCtxMax && out[2] == 16 && out[6] == 2);
    acmPut32(varReq, 0x2bu);
    assert(acmCallCmd(kAcmCmdGetEnvironmentVariable, varReq, 4, out, 26, &olen, false) == kAcmNotFound);
    acmPut32(varReq, 0x71u);
    acmPut32(varReq + 4, 0x12345678u);
    assert(acmCallCmd(kAcmCmdSetEnvironmentVariable, varReq, 8, out, 0, &olen, false) == kIOReturnSuccess);
    assert(acmCallCmd(kAcmCmdGetEnvironmentVariable, varReq, 4, out, 2, &olen, false) == kAcmErr);
    assert(acmCallCmd(kAcmCmdGetEnvironmentVariable, varReq, 4, out, 8, &olen, false) == kIOReturnSuccess &&
           olen == 4 && acmLe32(out) == 0x12345678u);
    assert(acmCallCmd(kAcmCmdSetEnvironmentVariable, varReq, 4, out, 0, &olen, false) == kIOReturnSuccess);
    assert(acmCallCmd(kAcmCmdGetEnvironmentVariable, varReq, 4, out, 8, &olen, false) == kAcmNotFound);

    // TRMLoadState (38) returns clean unlocked/unrestricted zero state across caller buffer sizes.
    memset(out, 0xa5, 32);
    assert(acmCallCmd(kAcmCmdTRMLoadState, nullptr, 0, out, 0, &olen, false) == kIOReturnSuccess && olen == 0);
    assert(acmCallCmd(kAcmCmdTRMLoadState, nullptr, 0, out, 4, &olen, false) == kIOReturnSuccess && olen == 4);
    for (int i = 0; i < 4; ++i) assert(out[i] == 0);
    memset(out, 0xa5, 32);
    assert(acmCallCmd(kAcmCmdTRMLoadState, nullptr, 0, out, 16, &olen, true) == kIOReturnSuccess && olen == 16);
    for (int i = 0; i < 16; ++i) assert(out[i] == 0);
    assert(acmCallCmd(kAcmCmdTRMLoadState, nullptr, 0, out, sizeof(out), &olen, false) == kIOReturnSuccess && olen == 16);

    // SEPControl ratchet query {1, 2, 0} -> 4 + 512 zero bytes.
    uint8_t sepReq[36] = {};
    memcpy(sepReq, ctx1, 16);
    acmPut32(sepReq + 20, 12u);
    acmPut32(sepReq + 24, 1u);
    acmPut32(sepReq + 28, 2u);
    assert(acmCallCmd(kAcmCmdSEPControl, sepReq, sizeof(sepReq), out, 516, &olen, true) == kIOReturnSuccess && olen == 516);
    assert(acmLe32(out) == 512u);

    // Accepted no-ops & unsupported property cmds.
    assert(strcmp(acmCmdName(kAcmCmdContextCreate), "ContextCreate") == 0);
    assert(strcmp(acmCmdName(kAcmCmdContextCreate2), "ContextCreate2") == 0);
    assert(strcmp(acmCmdName(kAcmCmdContextCreateTracked), "ContextCreateTracked") == 0);
    assert(strcmp(acmCmdName(kAcmCmdTRMLoadState), "TRMLoadState") == 0);
    assert(strcmp(acmCmdName(kAcmCmdSEPControl), "SEPControl") == 0);
    assert(acmCallCmd(kAcmCmdKernelControl, ctx1, 16, out, 0, &olen, false) == kIOReturnSuccess);
    acmPut32(varReq, 0x2bu);
    assert(acmCallCmd(kAcmCmdSetEnvironmentVariable, varReq, 4, out, 0, &olen, false) == kIOReturnSuccess);
    assert(acmCallCmd(kAcmCmdContextGetInfo, ctx1, 16, out, 64, &olen, false) == kAcmErr);
    assert(acmCallCmd(kAcmCmdContextCredentialGetProperty, ctx1, 16, out, 64, &olen, false) == kAcmErr);
    assert(acmCallCmd(kAcmCmdGlobalContextCredentialGetProperty, ctx1, 16, out, 64, &olen, false) == kAcmErr);
    assert(acmCallCmd(kAcmCmdGetAclAuthMethod, ctx1, 16, out, 64, &olen, false) == kAcmErr);

    // Kernel platform dispatch (AMFI / AppleLockdownMode via ACMKernelTransport).
    {
        uint8_t kctrlPkt[12] = {'D', 'R', 'C', 'S', static_cast<uint8_t>(kAcmCmdKernelControl), 0, 0, 0};
        acmPut32(kctrlPkt + 8, 36u);

        Descriptor mdBadIn;
        mdBadIn.inData = kctrlPkt;
        mdBadIn.inLen = sizeof(kctrlPkt);
        Descriptor mdBadOut;
        mdBadOut.outData = out;
        mdBadOut.outCap = sizeof(out);
        uint32_t pOutLen = 0, pCmd = 0;
        assert(acmDispatchPlatformCommand("unknownFn", &mdBadIn, &mdBadOut, &pOutLen, &pCmd) == kIOReturnUnsupported);
        assert(mdBadIn.prepared == 0 && mdBadOut.prepared == 0);

        const char *const kPlatNames[] = {"performCommandV3", "performCommandV2", "performCommand"};
        for (const char *fn : kPlatNames) {
            Descriptor mdInK;
            mdInK.inData = kctrlPkt;
            mdInK.inLen = sizeof(kctrlPkt);
            Descriptor mdOutK;
            mdOutK.outData = out;
            mdOutK.outCap = sizeof(out);
            pOutLen = sizeof(out);
            pCmd = 0;
            assert(acmDispatchPlatformCommand(fn, &mdInK, &mdOutK, &pOutLen, &pCmd) == kIOReturnSuccess);
            assert(pCmd == static_cast<uint32_t>(kAcmCmdKernelControl) && pOutLen == 0);
            assert(mdInK.prepared == 1 && mdInK.completed == 1);
            assert(mdOutK.prepared == 0 && mdOutK.completed == 0);
        }

        uint8_t createPkt[8] = {'D', 'R', 'C', 'S', static_cast<uint8_t>(kAcmCmdContextCreate2), 0, 0, 0};
        uint8_t platHandle[kAcmHandleWithPayloadBytes] = {};
        Descriptor mdInC;
        mdInC.inData = createPkt;
        mdInC.inLen = sizeof(createPkt);
        Descriptor mdOutC;
        mdOutC.outData = platHandle;
        mdOutC.outCap = sizeof(platHandle);
        pOutLen = sizeof(platHandle);
        pCmd = 0;
        assert(acmDispatchPlatformCommand("performCommandV3", &mdInC, &mdOutC, &pOutLen, &pCmd) == kIOReturnSuccess);
        assert(pCmd == static_cast<uint32_t>(kAcmCmdContextCreate2));
        assert(pOutLen == kAcmHandleWithPayloadBytes && (platHandle[0] & 1) == 1);
        assert(platHandle[16] == 0 && acmLe32(platHandle + 17) != 0);
        assert(mdInC.prepared == 1 && mdInC.completed == 1);
        assert(mdOutC.prepared == 1 && mdOutC.completed == 1);
        assert(acmCallCmd(kAcmCmdContextDelete, platHandle, 16, out, 0, &olen, false) == kIOReturnSuccess);
    }

    // 4. Key-13 transport seed + mode-2 wrap under ctx1, delete ctx1 (retaining ID in gGone), store key-7 on ctx2!
    uint8_t getReq[25] = {};
    memcpy(getReq, ctx1, 16);
    acmPut32(getReq + 16, 13u);
    getReq[20] = 1; // size query
    assert(acmCallCmd(kAcmCmdContextGetData, getReq, 21, out, 4, &olen, false) == kIOReturnSuccess && olen == 4 && acmLe32(out) == 32u);
    getReq[20] = 0;
    uint8_t key13[32];
    assert(acmCallCmd(kAcmCmdContextGetData, getReq, 21, key13, 32, &olen, true) == kIOReturnSuccess && olen == 32);

    const uint8_t ivMode2[16] = {10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25};
    uint8_t wrappedPw[128] = {};
    uint32_t wrappedPwLen = 0;
    acmWrapMode2(key13, ctx1, 16, ivMode2, reinterpret_cast<const uint8_t *>("1234"), 4, wrappedPw, &wrappedPwLen);
    assert(wrappedPwLen == 37 && wrappedPw[0] == 2);

    // Delete ctx1 before storing its wrapped blob on ctx2 -> tests gAcmGone[16] ring!
    assert(acmCallCmd(kAcmCmdContextDelete, ctx1, 16, out, 0, &olen, false) == kIOReturnSuccess);
    uint8_t setReq[256] = {};
    memcpy(setReq, ctx2, 16);
    acmPut32(setReq + 16, 7u);
    acmPut32(setReq + 20, wrappedPwLen);
    memcpy(setReq + 24, wrappedPw, wrappedPwLen);
    assert(acmCallCmd(kAcmCmdContextSetData, setReq, 24 + wrappedPwLen, out, 0, &olen, true) == kIOReturnSuccess);

    // Key-7 reads: short payload (profiled) gets plaintext "1234"; long payload (coreauthd) gets wrapped blob.
    memcpy(getReq, ctx2, 16);
    acmPut32(getReq + 16, 7u);
    getReq[20] = 1;
    assert(acmCallCmd(kAcmCmdContextGetData, getReq, 21, out, 4, &olen, false) == kIOReturnSuccess && olen == 4 && acmLe32(out) == 4u);
    getReq[20] = 0;
    assert(acmCallCmd(kAcmCmdContextGetData, getReq, 21, out, 64, &olen, true) == kIOReturnSuccess && olen == 4 && memcmp(out, "1234", 4) == 0);
    uint8_t longGet[34] = {};
    memcpy(longGet, ctx2, 16);
    acmPut32(longGet + 16, 7u);
    assert(acmCallCmd(kAcmCmdContextGetData, longGet, sizeof(longGet), out, 64, &olen, false) == kIOReturnSuccess &&
           olen == wrappedPwLen && memcmp(out, wrappedPw, wrappedPwLen) == 0);

    // Key-9 (DTO config 20 bytes) stored & retrieved intact.
    {
        uint8_t dto[20];
        for (unsigned i = 0; i < sizeof(dto); ++i) dto[i] = static_cast<uint8_t>(0xa0 + i);
        acmPut32(setReq + 16, 9u);
        acmPut32(setReq + 20, sizeof(dto));
        memcpy(setReq + 24, dto, sizeof(dto));
        assert(acmCallCmd(kAcmCmdContextSetData, setReq, 24 + sizeof(dto), out, 0, &olen, false) == kIOReturnSuccess);
        acmPut32(getReq + 16, 9u);
        getReq[20] = 1;
        assert(acmCallCmd(kAcmCmdContextGetData, getReq, 21, out, 4, &olen, false) == kIOReturnSuccess && acmLe32(out) == 20u);
        getReq[20] = 0;
        assert(acmCallCmd(kAcmCmdContextGetData, getReq, 21, out, 32, &olen, false) == kIOReturnSuccess &&
               olen == 20 && memcmp(out, dto, 20) == 0);
    }

    // Tampered mode-2 key-7 blob fails GCM tag check and is rejected by oneios_acm_resolve_secret / sel 15.
    {
        uint8_t ctxBad[17] = {};
        assert(acmCallCmd(kAcmCmdContextCreate, nullptr, 0, ctxBad, sizeof(ctxBad), &olen, false) == kIOReturnSuccess);
        uint8_t badBlob[128] = {};
        memcpy(badBlob, wrappedPw, wrappedPwLen);
        badBlob[wrappedPwLen - 1] ^= 0x40;
        uint8_t setBad[24 + 128] = {};
        memcpy(setBad, ctxBad, 16);
        acmPut32(setBad + 16, 7u);
        acmPut32(setBad + 20, wrappedPwLen);
        memcpy(setBad + 24, badBlob, wrappedPwLen);
        assert(acmCallCmd(kAcmCmdContextSetData, setBad, 24 + wrappedPwLen, out, 0, &olen, false) == kIOReturnSuccess);
        uint8_t tmpId[16];
        memcpy(tmpId, ctxBad, 16);
        uint32_t tmpLen = 16;
        assert(!oneios_acm_resolve_secret(tmpId, &tmpLen, sizeof(tmpId)));
        uint64_t tmpBag = 99;
        assert(changeSecret11(nullptr, 0, ctxBad, 16, &tmpBag) == kIOReturnBadArgument);
        assert(acmCallCmd(kAcmCmdContextDelete, ctxBad, 16, out, 0, &olen, false) == kIOReturnSuccess);
    }

    // 5. AKS sel 15 (11-scalar aks_change_secret_se) setting passcode via ACM context handles (old=empty ctx3, new=ctx2).
    uint8_t ctxEmpty[17] = {};
    assert(acmCallCmd(kAcmCmdContextCreate, nullptr, 0, ctxEmpty, sizeof(ctxEmpty), &olen, false) == kIOReturnSuccess);
    uint64_t tempBag = 0;
    assert(changeSecret11(ctxEmpty, 16, ctx2, 16, &tempBag) == kIOReturnSuccess && tempBag == kPasscodeTempBagHandle);
    assert(queryLockState() == kKeybagStateUnlockedSinceBoot);
    checkDeviceState(kAksSelExtendedDeviceState, 0x4, 0, 0, 0);

    // Selector 31 (aks_get_bag_uuid / aks_save_bag) returns stable 16B UUID via inline and descriptor output.
    {
        uint64_t hIn = 0;
        uint8_t uuid1[16] = {}, uuid2[32] = {};
        IOExternalMethodArguments stArgs;
        stArgs.scalarInput = &hIn;
        stArgs.scalarInputCount = 1;
        stArgs.structureOutput = uuid1;
        stArgs.structureOutputSize = sizeof(uuid1);
        assert(oneios_keystore_passcode(kAksSelGetBagUuid, &stArgs) == kIOReturnSuccess);
        assert(stArgs.structureOutputSize == 16);

        Descriptor uuidDesc;
        uuidDesc.outData = uuid2;
        uuidDesc.outCap = sizeof(uuid2);
        IOExternalMethodArguments dArgs;
        dArgs.scalarInput = &hIn;
        dArgs.scalarInputCount = 1;
        dArgs.structureOutputDescriptor = &uuidDesc;
        assert(oneios_keystore_passcode(kAksSelGetBagUuid, &dArgs) == kIOReturnSuccess);
        assert(uuidDesc.prepared == 1 && uuidDesc.completed == 1 && dArgs.structureOutputDescriptorSize == 16);
        assert(memcmp(uuid1, uuid2, 16) == 0);

        uint8_t tiny[4] = {}, mid[8] = {};
        IOExternalMethodArguments tArgs;
        tArgs.scalarInput = &hIn;
        tArgs.scalarInputCount = 1;
        tArgs.structureOutput = tiny;
        tArgs.structureOutputSize = sizeof(tiny);
        assert(oneios_keystore_passcode(kAksSelGetBagUuid, &tArgs) == kIOReturnNoSpace);
        tArgs.structureOutput = mid;
        tArgs.structureOutputSize = sizeof(mid);
        assert(oneios_keystore_passcode(kAksSelGetBagUuid, &tArgs) == kIOReturnSuccess && tArgs.structureOutputSize == 8);
        assert(memcmp(mid, uuid1, 8) == 0);
        tArgs.structureOutput = nullptr;
        tArgs.structureOutputSize = 0;
        assert(oneios_keystore_passcode(kAksSelGetBagUuid, &tArgs) == kIOReturnSuccess);
    }

    // 6. Lock + sel 26 assert_hold -> kIOReturnNotPermitted; gClassKey item Class C/D vs Class A/B gating.
    assert(lockBag() == kIOReturnSuccess);
    assert(assertHold() == kIOReturnNotPermitted);
    assert(keystorePasscodeUnwrapLocked(1));
    assert(!keystorePasscodeUnwrapLocked(3));
    // Verify pre-passcode gClassKey item still unwraps when unlocked (and Class 1 key itself never changed).
    assert(acmGcmDecrypt(class1RootKey, itemIv, sizeof(itemIv), nullptr, 0, itemCt, sizeof(itemCt), itemTag, itemOut));
    assert(memcmp(itemOut, itemPlain, sizeof(itemPlain)) == 0);

    // 7. ACM AddCredential + VerifyPolicy + sel 42 aks_verify_password(_with_acm).
    {
        uint8_t addCred[16 + 32 + 128] = {};
        memcpy(addCred, ctxEmpty, 16);
        acmPut32(addCred + 16, kAcmCredPasscodeValidated);
        assert(acmCallCmd(kAcmCmdAddCredential, addCred, sizeof(addCred), out, 0, &olen, false) == kAcmErr);
        acmPut32(addCred + 16, kAcmCredBiometryMatched);
        assert(acmCallCmd(kAcmCmdAddCredential, addCred, sizeof(addCred), out, 0, &olen, false) == kAcmErr);

        // Wrong passphrase via AddCredential: command succeeds, VerifyPolicy says NOT satisfied (0).
        acmPut32(addCred + 16, kAcmCredPassphraseEntered);
        acmPut32(addCred + 16 + 0x1c, 4u);
        memcpy(addCred + 48, "9999", 4);
        assert(acmCallCmd(kAcmCmdAddCredential, addCred, 48 + 4, out, 0, &olen, false) == kIOReturnSuccess);
        checkDeviceState(kAksSelDeviceState, 0x5, 1, 0, 1);

        uint8_t polReq[64] = {};
        memcpy(polReq, ctxEmpty, 16);
        memcpy(polReq + 16, "DeviceOwnerAuthentication", 26);
        assert(acmCallCmd(kAcmCmdVerifyPolicy, polReq, 16 + 26, out, 532, &olen, true) == kIOReturnSuccess && olen == 532);
        assert(acmLe32(out) == 0u && acmLe32(out + 4) == 1u && acmLe32(out + 16) == 512u);

        // Right passphrase via AddCredential: VerifyPolicy says satisfied (1).
        memcpy(addCred + 48, "1234", 4);
        assert(acmCallCmd(kAcmCmdAddCredential, addCred, 48 + 4, out, 0, &olen, true) == kIOReturnSuccess);
        assert(acmCallCmd(kAcmCmdVerifyPolicy, polReq, 16 + 26, out, 532, &olen, false) == kIOReturnSuccess && olen == 532);
        assert(acmLe32(out) == 1u && acmLe32(out + 8) == 1u);

        // BiometricRatchetAuthentication on global zero context is satisfied.
        uint8_t ratchetPol[64] = {};
        memcpy(ratchetPol + 16, "BiometricRatchetAuthentication", 31);
        assert(acmCallCmd(kAcmCmdVerifyPolicy, ratchetPol, 16 + 31, out, 532, &olen, false) == kIOReturnSuccess && acmLe32(out) == 1u);

        // RemoveCredentialsByType clears satisfaction.
        assert(acmCallCmd(kAcmCmdRemoveCredentialsByType, ctxEmpty, 16, out, 0, &olen, false) == kIOReturnSuccess);
        assert(acmCallCmd(kAcmCmdVerifyPolicy, polReq, 16 + 26, out, 532, &olen, false) == kIOReturnSuccess && acmLe32(out) == 0u);

        // AddCredential also accepts mode-2 wrapped passphrase, expires after kAcmTtlSec, and clears via RemoveCredentialsByValue.
        acmPut32(addCred + 16 + 0x1c, wrappedPwLen);
        memcpy(addCred + 48, wrappedPw, wrappedPwLen);
        assert(acmCallCmd(kAcmCmdAddCredential, addCred, 48 + wrappedPwLen, out, 0, &olen, true) == kIOReturnSuccess);
        assert(acmCallCmd(kAcmCmdVerifyPolicy, polReq, 16 + 26, out, 532, &olen, false) == kIOReturnSuccess && acmLe32(out) == 1u);
        gNowNs += (kAcmTtlSec + 1) * kNsecPerSec;
        assert(acmCallCmd(kAcmCmdVerifyPolicy, polReq, 16 + 26, out, 532, &olen, false) == kIOReturnSuccess && acmLe32(out) == 0u);
        assert(acmCallCmd(kAcmCmdAddCredential, addCred, 48 + wrappedPwLen, out, 0, &olen, false) == kIOReturnSuccess);
        assert(acmCallCmd(kAcmCmdVerifyPolicy, polReq, 16 + 26, out, 532, &olen, false) == kIOReturnSuccess && acmLe32(out) == 1u);
        assert(acmCallCmd(kAcmCmdRemoveCredentialsByValue, ctxEmpty, 16, out, 0, &olen, false) == kIOReturnSuccess);
        assert(acmCallCmd(kAcmCmdVerifyPolicy, polReq, 16 + 26, out, 532, &olen, false) == kIOReturnSuccess && acmLe32(out) == 0u);
    }

    // sel 42 verifies literal passcode, 16-byte ACM handle, Descriptor packed input, and backoff enforcement.
    assert(verifyPasswordUserPacked(reinterpret_cast<const uint8_t *>("1234"), 4, 0) == kIOReturnSuccess);
    assert(gPasscode.locked);
    assert(verifyPasswordUserPacked(ctx2, 16, 1) == kIOReturnSuccess);
    assert(gPasscode.locked);
    {
        uint8_t packedDesc[12] = {};
        acmPut32(packedDesc, 1u);
        acmPut32(packedDesc + 4, 4u);
        memcpy(packedDesc + 8, "1234", 4);
        Descriptor pDesc;
        pDesc.inData = packedDesc;
        pDesc.inLen = sizeof(packedDesc);
        IOExternalMethodArguments pArgs;
        pArgs.structureInputDescriptor = &pDesc;
        assert(oneios_keystore_passcode(kAksSelVerifyPassword, &pArgs) == kIOReturnSuccess);
        assert(pDesc.prepared == 1 && pDesc.completed == 1);
    }
    for (int i = 0; i < 4; ++i) assert(verifyPasswordUserPacked(reinterpret_cast<const uint8_t *>("bad1"), 4, 0) == kAksBadPassword);
    assert(verifyPasswordUserPacked(reinterpret_cast<const uint8_t *>("bad1"), 4, 0) == kAksBadPassword); // 5 -> 60s backoff
    assert(verifyPasswordUserPacked(reinterpret_cast<const uint8_t *>("1234"), 4, 0) == kAksBusy);
    gNowNs += 60ULL * kNsecPerSec;

    // 8. BFU -> AFU transition: Class C gated before first unlock, lifted on unlock + 0xe3ffd00f notification.
    IOLockLock(gPasscodeLock);
    gPasscode.unlocked_since_boot = false;
    gPasscode.locked = true;
    IOLockUnlock(gPasscodeLock);
    assert(keystorePasscodeUnwrapLocked(3));
    const uint32_t beforeStatus = gNotifyCount;
    const uint32_t beforeFirst = gFirstUnlockNotifyCount;
    assert(unlockBagStruct("1234") == kIOReturnSuccess);
    assert(gNotifyCount > beforeStatus && gFirstUnlockNotifyCount == beforeFirst + 1);
    assert(!keystorePasscodeUnwrapLocked(3) && !keystorePasscodeUnwrapLocked(1));

    // 9. Change passcode to a long 128B secret wrapped in mode 2 (exceeding 64B buffer limit), then remove.
    uint8_t longPw[128];
    for (unsigned i = 0; i < sizeof(longPw); ++i) longPw[i] = static_cast<uint8_t>('A' + (i % 26));
    uint8_t ctxLong[17] = {};
    assert(acmCallCmd(kAcmCmdContextCreate, nullptr, 0, ctxLong, sizeof(ctxLong), &olen, false) == kIOReturnSuccess);
    uint8_t wrappedLong[200] = {};
    uint32_t wrappedLongLen = 0;
    acmWrapMode2(key13, ctxLong, 16, ivMode2, longPw, sizeof(longPw), wrappedLong, &wrappedLongLen);
    assert(wrappedLongLen == 33 + 128);
    uint8_t setLong[24 + 200] = {};
    memcpy(setLong, ctxLong, 16);
    acmPut32(setLong + 16, 7u);
    acmPut32(setLong + 20, wrappedLongLen);
    memcpy(setLong + 24, wrappedLong, wrappedLongLen);
    assert(acmCallCmd(kAcmCmdContextSetData, setLong, 24 + wrappedLongLen, out, 0, &olen, false) == kIOReturnSuccess);
    assert(changeSecret11(ctx2, 16, ctxLong, 16, &tempBag) == kIOReturnSuccess && tempBag == kPasscodeTempBagHandle);
    assert(verifyPasswordUserPacked(ctxLong, 16, 1) == kIOReturnSuccess);

    // Remove passcode via ctxLong -> empty ctxEmpty, verify no-passcode state + gClassKey item still intact.
    assert(changeSecret11(ctxLong, 16, ctxEmpty, 16, &tempBag) == kIOReturnSuccess && tempBag == kPasscodeTempBagHandle);
    checkDeviceState(kAksSelExtendedDeviceState, 0x6, 3, 0, 0);
    assert(assertHold() == kIOReturnSuccess);
    assert(acmGcmDecrypt(class1RootKey, itemIv, sizeof(itemIv), nullptr, 0, itemCt, sizeof(itemCt), itemTag, itemOut));
    assert(memcmp(itemOut, itemPlain, sizeof(itemPlain)) == 0);

    // 10. Literal 16-byte passcode that is NOT an ACM context ID stays usable as a literal passcode.
    const char lit16[17] = "0123456789abcdef";
    assert(changeSecretStruct("", lit16) == kIOReturnSuccess);
    assert(lockBag() == kIOReturnSuccess);
    assert(unlockBagStruct(lit16) == kIOReturnSuccess);
    assert(changeSecretStruct(lit16, "") == kIOReturnSuccess);

    // 11. ACM biometry arming (pinned/unpinned, single-consume, wrong ctx, expiry) + AFU/BFU/backoff unlock.
    {
        assert(changeSecretStruct("", "2468") == kIOReturnSuccess);
        assert(lockBag() == kIOReturnSuccess);

        uint8_t ctxA[17] = {}, ctxB[17] = {}, outBio[536] = {};
        assert(acmCallCmd(kAcmCmdContextCreate, nullptr, 0, ctxA, sizeof(ctxA), &olen, false) == kIOReturnSuccess);
        assert(acmCallCmd(kAcmCmdContextCreate, nullptr, 0, ctxB, sizeof(ctxB), &olen, false) == kIOReturnSuccess);

        uint8_t bioCred[16 + 32] = {};
        acmPut32(bioCred + 16, kAcmCredBiometryMatched);

        // Pinned arming for ctxA: ctxB fails without consuming arm, ctxA succeeds once, second consume fails.
        assert(oneios_acm_arm_biometry(ctxA));
        memcpy(bioCred, ctxB, 16);
        assert(acmCallCmd(kAcmCmdAddCredential, bioCred, sizeof(bioCred), outBio, 0, &olen, false) == kAcmErr);
        memcpy(bioCred, ctxA, 16);
        assert(acmCallCmd(kAcmCmdAddCredential, bioCred, sizeof(bioCred), outBio, 0, &olen, false) == kIOReturnSuccess);
        assert(acmCallCmd(kAcmCmdAddCredential, bioCred, sizeof(bioCred), outBio, 0, &olen, false) == kAcmErr);

        uint8_t polReq[64] = {};
        memcpy(polReq, ctxA, 16);
        memcpy(polReq + 16, "DeviceOwnerAuthentication", 26);
        assert(acmCallCmd(kAcmCmdVerifyPolicy, polReq, 16 + 26, outBio, 532, &olen, false) == kIOReturnSuccess);
        assert(acmLe32(outBio) == 1u);

        // Unpinned arming (NULL) allows ctxB once, then double-consume fails; expired arming fails.
        assert(oneios_acm_arm_biometry(nullptr));
        memcpy(bioCred, ctxB, 16);
        assert(acmCallCmd(kAcmCmdAddCredential, bioCred, sizeof(bioCred), outBio, 0, &olen, false) == kIOReturnSuccess);
        assert(acmCallCmd(kAcmCmdAddCredential, bioCred, sizeof(bioCred), outBio, 0, &olen, false) == kAcmErr);

        assert(oneios_acm_arm_biometry(ctxB));
        gNowNs += (kAcmBioArmSec + 1) * kNsecPerSec;
        assert(acmCallCmd(kAcmCmdAddCredential, bioCred, sizeof(bioCred), outBio, 0, &olen, false) == kAcmErr);

        // Re-arm & attach fresh biometry to ctxA (no key-7 passcode on ctxA).
        assert(acmCallCmd(kAcmCmdRemoveCredentialsByType, ctxA, 16, outBio, 0, &olen, false) == kIOReturnSuccess);
        assert(oneios_acm_arm_biometry(ctxA));
        memcpy(bioCred, ctxA, 16);
        assert(acmCallCmd(kAcmCmdAddCredential, bioCred, sizeof(bioCred), outBio, 0, &olen, false) == kIOReturnSuccess);

        auto unlockDeviceWithAcm = [](uint32_t sel, const uint8_t *ctx16, bool useUserPtr) -> IOReturn {
            IOExternalMethodArguments uArgs;
            if (useUserPtr) {
                uint64_t in[3] = {0, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ctx16)), 16};
                uArgs.scalarInput = in;
                uArgs.scalarInputCount = 3;
                return oneios_keystore_passcode(sel, &uArgs);
            }
            uint64_t in = 0;
            uArgs.scalarInput = &in;
            uArgs.scalarInputCount = 1;
            uArgs.structureInput = ctx16;
            uArgs.structureInputSize = 16;
            return oneios_keystore_passcode(sel, &uArgs);
        };

        // BFU: biometric unlock MUST be refused before first passcode unlock.
        IOLockLock(gPasscodeLock);
        gPasscode.unlocked_since_boot = false;
        gPasscode.locked = true;
        IOLockUnlock(gPasscodeLock);
        assert(unlockDeviceWithAcm(kAksSelUnlockDevice, ctxA, false) == kAksBadPassword);
        assert(gPasscode.locked && !gPasscode.unlocked_since_boot);
        assert(unlockDeviceWithAcm(kAksSelUnlockBag, ctxA, true) == kAksBadPassword);
        assert(gPasscode.locked && !gPasscode.unlocked_since_boot);

        // First unlock with real passcode transitions to AFU, then re-lock.
        assert(unlockBagStruct("2468") == kIOReturnSuccess);
        assert(gPasscode.unlocked_since_boot && !gPasscode.locked);
        assert(lockBag() == kIOReturnSuccess);

        // AFU with 4 failed attempts (not yet in backoff): biometric unlock MUST still succeed & clear failures!
        for (int i = 0; i < 4; ++i) assert(unlockBagStruct("0000") == kAksBadPassword);
        assert(gPasscode.failed_attempts == 4 && gPasscode.backoff_until_ns == 0);
        const uint32_t beforeBioUnlockNotify = gNotifyCount;
        assert(unlockDeviceWithAcm(kAksSelUnlockDevice, ctxA, false) == kIOReturnSuccess);
        assert(!gPasscode.locked && gPasscode.failed_attempts == 0 && gPasscode.backoff_until_ns == 0);
        assert(gPasscode.master_key[0] != 0 || gPasscode.master_key[1] != 0);
        assert(gNotifyCount > beforeBioUnlockNotify);

        // AFU during backoff: biometric unlock MUST be refused with kAksBusy.
        assert(lockBag() == kIOReturnSuccess);
        for (int i = 0; i < 5; ++i) assert(unlockBagStruct("0000") == kAksBadPassword);
        assert(unlockDeviceWithAcm(kAksSelUnlockDevice, ctxA, true) == kAksBusy);
        assert(gPasscode.locked);

        // Advance past backoff: user-pointer ABI AFU biometric unlock via ctxA succeeds.
        gNowNs += 60ULL * kNsecPerSec;
        assert(unlockDeviceWithAcm(kAksSelUnlockDevice, ctxA, true) == kIOReturnSuccess);
        assert(!gPasscode.locked && gPasscode.failed_attempts == 0);

        // Expired biometry TTL (> kAcmTtlSec) is refused even AFU.
        assert(lockBag() == kIOReturnSuccess);
        gNowNs += (kAcmTtlSec + 1) * kNsecPerSec;
        assert(unlockDeviceWithAcm(kAksSelUnlockDevice, ctxA, false) == kAksBadPassword);
        assert(gPasscode.locked);

        assert(unlockBagStruct("2468") == kIOReturnSuccess);
        assert(changeSecretStruct("2468", "") == kIOReturnSuccess);
        assert(acmCallCmd(kAcmCmdContextDelete, ctxA, 16, outBio, 0, &olen, false) == kIOReturnSuccess);
        assert(acmCallCmd(kAcmCmdContextDelete, ctxB, 16, outBio, 0, &olen, false) == kIOReturnSuccess);
    }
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

    // Off-gate S24U invariance: ACM commands (36/38/25) return kIOReturnNotPermitted even before args deref.
    assert(!acmInitState());
    assert(acmDispatchExternalMethod(0, nullptr, nullptr) == kIOReturnNotPermitted);
    {
        uint8_t dummyOut[32] = {};
        uint32_t dummyLen = 0;
        assert(acmCallCmd(kAcmCmdContextCreate2, nullptr, 0, dummyOut, sizeof(dummyOut), &dummyLen, false) == kIOReturnNotPermitted);
        assert(acmCallCmd(kAcmCmdTRMLoadState, nullptr, 0, dummyOut, 16, &dummyLen, false) == kIOReturnNotPermitted);
        uint8_t varReq[4] = {0x45, 0, 0, 0};
        assert(acmCallCmd(kAcmCmdGetEnvironmentVariable, varReq, 4, dummyOut, sizeof(dummyOut), &dummyLen, false) == kIOReturnNotPermitted);
    }

    // Software keystore volume mapping (65) and TRM status (107) work even with oneios-aks-passcode = 0.
    {
        uint64_t volIn[2] = {0, 0};
        uint8_t volCookie[48] = {};
        IOExternalMethodArguments volArgs;
        volArgs.scalarInput = volIn;
        volArgs.scalarInputCount = 2;
        volArgs.structureInput = volCookie;
        volArgs.structureInputSize = sizeof(volCookie);
        assert(keystoreMigrationReply(65, &volArgs) == kIOReturnSuccess);
        volArgs.structureInputSize = 12;
        assert(keystoreMigrationReply(65, &volArgs) == kIOReturnBadArgument);

        uint64_t trmStatus = 9;
        IOExternalMethodArguments trmArgs;
        trmArgs.scalarOutput = &trmStatus;
        trmArgs.scalarOutputCount = 1;
        assert(keystoreMigrationReply(107, &trmArgs) == kIOReturnSuccess && trmStatus == 0);
        trmArgs.scalarInput = volIn;
        trmArgs.scalarInputCount = 1;
        assert(keystoreMigrationReply(107, &trmArgs) == kIOReturnBadArgument);
    }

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

    testAcmAndAks27();
    return 0;
}
