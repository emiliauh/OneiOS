// SPDX-License-Identifier: BSD-2-Clause-Patent
// Included by OneiOSKeyStore.cpp (and host tests with ONEIOS_HOST_TEST=1) for opt-in AppleCredentialManager.
// Wire protocol, 'DRCS' framing, HKDF-SHA256 "acm_transport" + AES-256-GCM mode 2 wrap format, and iOS 27.2
// context/credential semantics derived from coreycusick/ios-guacamole (MIT License, xnu12377-passcode.diff)
// and DenialOfGravity/ios-redfin (MIT License, patches 1195-1197).
//
// Requires the includer (and OneiOSKeyStorePasscode.inc) to provide:
//   oneios_aks_passcode_enabled(), read_random(void *, unsigned int), aksPasscodeNowNs()
//   passcodeWipe(void *, size_t), passcodeCtEqual(const uint8_t *, const uint8_t *, size_t)
//   passcodeSha256(...), passcodeHmacSha256(...)
//   passcodeCheckKbuf(const uint8_t *, uint32_t, bool), passcodeInBackoff()
//   IOLock*, IOLockAlloc/IOLockLock/IOLockUnlock
//   IOByteCount, IOReturn, IOExternalMethodArguments, IOMallocData/IOMallocZeroData/IOFreeData

namespace {
constexpr uint32_t kAcmMagic = 0x53435244u; // 'DRCS'
constexpr uint32_t kAcmHdrBytes = 8;
constexpr uint32_t kAcmIoMax = 16384;
constexpr uint32_t kAcmCtxMax = 64;
constexpr uint32_t kAcmIdBytes = 16;
constexpr uint32_t kAcmHandleWithPayloadBytes = kAcmIdBytes + 5; // 16B handle + 1B flag + 4B LE payload
constexpr uint32_t kAcmCredHdrBytes = 32;
constexpr uint32_t kAcmCtxDataSlots = 8;
constexpr uint32_t kAcmDataMaxBytes = kPasscodeMaxBytes + 64; // fits 256B mode-2 wrapped secret (33 + 256)
constexpr uint32_t kAcmGoneMax = 16;
constexpr uint64_t kAcmTtlSec = 600;
constexpr uint64_t kAcmBioArmSec = 5;

constexpr IOReturn kAcmErr = static_cast<IOReturn>(-3);
constexpr IOReturn kAcmNotFound = static_cast<IOReturn>(-7);

enum : uint32_t {
    kAcmCredPasscodeValidated = 1,
    kAcmCredPassphraseEntered = 2,
    kAcmCredBiometryMatched = 3,
    kAcmCredUserConsent = 4,
    kAcmCredPasscodeValidated2 = 10,
    kAcmCredDeviceRestrictedMode = 11,
    kAcmCredMax = 21,
};

enum : uint32_t {
    kAcmCmdContextCreate = 1,
    kAcmCmdContextDelete = 2,
    kAcmCmdVerifyPolicy = 3,
    kAcmCmdAddCredential = 5,
    kAcmCmdRemoveCredentialsByValue = 6,
    kAcmCmdRemoveCredentialsByType = 9,
    kAcmCmdContextCreateWithExternalForm = 18,
    kAcmCmdContextGetExternalForm = 19,
    kAcmCmdGetEnvironmentVariable = 25,
    kAcmCmdKernelControl = 26,
    kAcmCmdGlobalContextCredentialGetProperty = 27,
    kAcmCmdKernDoubleClickNotify = 28,
    kAcmCmdGetAclAuthMethod = 31,
    kAcmCmdContextCredentialGetProperty = 33,
    kAcmCmdContextCreate2 = 36,
    kAcmCmdContextCreateWithExternalForm2 = 37,
    kAcmCmdTRMLoadState = 38,
    kAcmCmdContextSetData = 40,
    kAcmCmdContextGetData = 41,
    kAcmCmdSetEnvironmentVariable = 44,
    kAcmCmdPublishTrustedAccessories = 45,
    kAcmCmdContextGetInfo = 46,
    kAcmCmdContextLoadFromImage = 48,
    kAcmCmdContextUnloadToImage = 49,
    kAcmCmdSEPControl = 51,
    kAcmCmdContextCreateTracked = 52,
};

uint32_t acmLe32(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

void acmPut32(uint8_t *p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

const char *acmCmdName(uint32_t cmd)
{
    switch (cmd) {
    case kAcmCmdContextCreate: return "ContextCreate";
    case kAcmCmdContextDelete: return "ContextDelete";
    case kAcmCmdVerifyPolicy: return "VerifyPolicy";
    case kAcmCmdAddCredential: return "AddCredential";
    case kAcmCmdRemoveCredentialsByValue: return "RemoveCredentialsByValue";
    case kAcmCmdRemoveCredentialsByType: return "RemoveCredentialsByType";
    case kAcmCmdContextCreateWithExternalForm: return "ContextCreateWithExternalForm";
    case kAcmCmdContextGetExternalForm: return "ContextGetExternalForm";
    case kAcmCmdGetEnvironmentVariable: return "GetEnvironmentVariable";
    case kAcmCmdKernelControl: return "KernelControl";
    case kAcmCmdGlobalContextCredentialGetProperty: return "GlobalContextCredentialGetProperty";
    case kAcmCmdKernDoubleClickNotify: return "KernDoubleClickNotify";
    case kAcmCmdGetAclAuthMethod: return "GetAclAuthMethod";
    case kAcmCmdContextCredentialGetProperty: return "ContextCredentialGetProperty";
    case kAcmCmdContextCreate2: return "ContextCreate2";
    case kAcmCmdContextCreateWithExternalForm2: return "ContextCreateWithExternalForm2";
    case kAcmCmdTRMLoadState: return "TRMLoadState";
    case kAcmCmdContextSetData: return "ContextSetData";
    case kAcmCmdContextGetData: return "ContextGetData";
    case kAcmCmdSetEnvironmentVariable: return "SetEnvironmentVariable";
    case kAcmCmdPublishTrustedAccessories: return "PublishTrustedAccessories";
    case kAcmCmdContextGetInfo: return "ContextGetInfo";
    case kAcmCmdContextLoadFromImage: return "ContextLoadFromImage";
    case kAcmCmdContextUnloadToImage: return "ContextUnloadToImage";
    case kAcmCmdSEPControl: return "SEPControl";
    case kAcmCmdContextCreateTracked: return "ContextCreateTracked";
    default: return "?";
    }
}

// ---- RFC 5869 HKDF-SHA256 (self-contained using SHA256_CTX) ----

void acmHmacSha256Parts(const uint8_t *key, size_t keyLen,
                         const uint8_t *p1, size_t l1,
                         const uint8_t *p2, size_t l2,
                         const uint8_t *p3, size_t l3,
                         uint8_t out[32])
{
    uint8_t block[64] = {};
    if (keyLen > 64) {
        passcodeSha256(key, keyLen, block);
    } else if (keyLen > 0) {
        memcpy(block, key, keyLen);
    }
    uint8_t pad[64], inner[32];
    for (unsigned i = 0; i < 64; ++i) pad[i] = static_cast<uint8_t>(block[i] ^ 0x36);
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, pad, 64);
    if (l1) SHA256_Update(&ctx, p1, l1);
    if (l2) SHA256_Update(&ctx, p2, l2);
    if (l3) SHA256_Update(&ctx, p3, l3);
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

bool acmHkdfSha256(const uint8_t *ikm, size_t ikmLen,
                    const uint8_t *salt, size_t saltLen,
                    const uint8_t *info, size_t infoLen,
                    uint8_t *out, size_t outLen)
{
    if (!out || outLen > 255u * 32u) return false;
    if (outLen == 0) return true;
    static const uint8_t kZeroSalt[32] = {};
    if (!salt || saltLen == 0) {
        salt = kZeroSalt;
        saltLen = sizeof(kZeroSalt);
    }
    uint8_t prk[32];
    acmHmacSha256Parts(salt, saltLen, ikm, ikmLen, nullptr, 0, nullptr, 0, prk);

    uint8_t t[32];
    size_t tLen = 0;
    size_t written = 0;
    uint8_t counter = 1;
    while (written < outLen) {
        acmHmacSha256Parts(prk, sizeof(prk), t, tLen, info, infoLen, &counter, 1, t);
        tLen = sizeof(t);
        size_t take = outLen - written;
        if (take > sizeof(t)) take = sizeof(t);
        memcpy(out + written, t, take);
        written += take;
        ++counter;
    }
    passcodeWipe(prk, sizeof(prk));
    passcodeWipe(t, sizeof(t));
    return true;
}

// ---- Self-contained AES-256-GCM (NIST SP 800-38D encrypt & decrypt, 12B or arbitrary IV + AAD) ----

const uint8_t kAesSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

inline uint8_t acmAesXtime(uint8_t x)
{
    return static_cast<uint8_t>((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}

void acmAes256Expand(const uint8_t key[32], uint8_t rk[240])
{
    uint8_t rcon = 1;
    memcpy(rk, key, 32);
    for (int i = 8; i < 60; ++i) {
        uint8_t t[4];
        memcpy(t, rk + 4 * (i - 1), 4);
        if (i % 8 == 0) {
            const uint8_t a = t[0];
            t[0] = kAesSbox[t[1]] ^ rcon;
            t[1] = kAesSbox[t[2]];
            t[2] = kAesSbox[t[3]];
            t[3] = kAesSbox[a];
            rcon = acmAesXtime(rcon);
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; ++j) t[j] = kAesSbox[t[j]];
        }
        for (int j = 0; j < 4; ++j) {
            rk[4 * i + j] = static_cast<uint8_t>(rk[4 * (i - 8) + j] ^ t[j]);
        }
    }
}

void acmAes256Block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(in[i] ^ rk[i]);
    for (int r = 1; r <= 14; ++r) {
        for (int i = 0; i < 16; ++i) t[i] = kAesSbox[s[(i + 4 * (i % 4)) % 16]];
        if (r < 14) {
            for (int c = 0; c < 4; ++c) {
                uint8_t *a = t + 4 * c;
                const uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
                const uint8_t x = static_cast<uint8_t>(a0 ^ a1 ^ a2 ^ a3);
                a[0] ^= static_cast<uint8_t>(x ^ acmAesXtime(static_cast<uint8_t>(a0 ^ a1)));
                a[1] ^= static_cast<uint8_t>(x ^ acmAesXtime(static_cast<uint8_t>(a1 ^ a2)));
                a[2] ^= static_cast<uint8_t>(x ^ acmAesXtime(static_cast<uint8_t>(a2 ^ a3)));
                a[3] ^= static_cast<uint8_t>(x ^ acmAesXtime(static_cast<uint8_t>(a3 ^ a0)));
            }
        }
        for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(t[i] ^ rk[16 * r + i]);
    }
    memcpy(out, s, 16);
    passcodeWipe(s, sizeof(s));
    passcodeWipe(t, sizeof(t));
}

void acmGhashMul(uint8_t x[16], const uint8_t h[16])
{
    uint8_t z[16] = {}, v[16];
    memcpy(v, h, 16);
    for (int i = 0; i < 128; ++i) {
        if (x[i / 8] & (0x80 >> (i % 8))) {
            for (int j = 0; j < 16; ++j) z[j] ^= v[j];
        }
        const int lsb = v[15] & 1;
        for (int j = 15; j > 0; --j) {
            v[j] = static_cast<uint8_t>((v[j] >> 1) | (v[j - 1] << 7));
        }
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xe1;
    }
    memcpy(x, z, 16);
    passcodeWipe(z, sizeof(z));
    passcodeWipe(v, sizeof(v));
}

void acmGhashUpdate(uint8_t s[16], const uint8_t h[16], const uint8_t *data, size_t len)
{
    for (size_t off = 0; off < len; off += 16) {
        for (size_t j = 0; j < 16 && off + j < len; ++j) {
            s[j] ^= data[off + j];
        }
        acmGhashMul(s, h);
    }
}

void acmGcmInc32(uint8_t ctr[16])
{
    for (int j = 15; j >= 12; --j) {
        if (++ctr[j] != 0) break;
    }
}

void acmGcmComputeJ0(const uint8_t h[16], const uint8_t *iv, size_t ivLen, uint8_t j0[16])
{
    memset(j0, 0, 16);
    if (ivLen == 12) {
        memcpy(j0, iv, 12);
        j0[15] = 1;
        return;
    }
    acmGhashUpdate(j0, h, iv, ivLen);
    const uint64_t ivBits = static_cast<uint64_t>(ivLen) * 8ULL;
    for (int j = 0; j < 8; ++j) {
        j0[15 - j] ^= static_cast<uint8_t>(ivBits >> (8 * j));
    }
    acmGhashMul(j0, h);
}

void acmGcmFinishTag(const uint8_t rk[240], const uint8_t h[16], const uint8_t j0[16],
                     uint8_t s[16], size_t aadLen, size_t dataLen, uint8_t tag[16])
{
    uint8_t lengths[16] = {};
    const uint64_t aBits = static_cast<uint64_t>(aadLen) * 8ULL;
    const uint64_t cBits = static_cast<uint64_t>(dataLen) * 8ULL;
    for (int j = 0; j < 8; ++j) {
        lengths[7 - j] = static_cast<uint8_t>(aBits >> (8 * j));
        lengths[15 - j] = static_cast<uint8_t>(cBits >> (8 * j));
    }
    for (int j = 0; j < 16; ++j) s[j] ^= lengths[j];
    acmGhashMul(s, h);

    uint8_t e0[16];
    acmAes256Block(rk, j0, e0);
    for (int j = 0; j < 16; ++j) tag[j] = static_cast<uint8_t>(e0[j] ^ s[j]);
    passcodeWipe(e0, sizeof(e0));
}

bool acmGcmEncrypt(const uint8_t key[32], const uint8_t *iv, size_t ivLen,
                   const uint8_t *aad, size_t aadLen,
                   const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16])
{
    if (!key || !iv || !ivLen || !tag || (len && (!pt || !ct)) || (aadLen && !aad)) return false;
    uint8_t rk[240], h[16] = {}, j0[16], ctr[16], blk[16], s[16] = {};
    acmAes256Expand(key, rk);
    acmAes256Block(rk, h, h);
    acmGcmComputeJ0(h, iv, ivLen, j0);
    memcpy(ctr, j0, 16);

    acmGhashUpdate(s, h, aad, aadLen);
    for (size_t off = 0; off < len; off += 16) {
        acmGcmInc32(ctr);
        acmAes256Block(rk, ctr, blk);
        for (size_t j = 0; j < 16 && off + j < len; ++j) {
            const uint8_t c = static_cast<uint8_t>(pt[off + j] ^ blk[j]);
            ct[off + j] = c;
            s[j] ^= c;
        }
        acmGhashMul(s, h);
    }
    acmGcmFinishTag(rk, h, j0, s, aadLen, len, tag);

    passcodeWipe(rk, sizeof(rk));
    passcodeWipe(h, sizeof(h));
    passcodeWipe(j0, sizeof(j0));
    passcodeWipe(ctr, sizeof(ctr));
    passcodeWipe(blk, sizeof(blk));
    passcodeWipe(s, sizeof(s));
    return true;
}

bool acmGcmDecrypt(const uint8_t key[32], const uint8_t *iv, size_t ivLen,
                   const uint8_t *aad, size_t aadLen,
                   const uint8_t *ct, size_t len, const uint8_t tag[16], uint8_t *pt)
{
    if (!key || !iv || !ivLen || !tag || (len && (!ct || !pt)) || (aadLen && !aad)) return false;
    uint8_t rk[240], h[16] = {}, j0[16], ctr[16], blk[16], s[16] = {}, expected[16];
    acmAes256Expand(key, rk);
    acmAes256Block(rk, h, h);
    acmGcmComputeJ0(h, iv, ivLen, j0);
    memcpy(ctr, j0, 16);

    acmGhashUpdate(s, h, aad, aadLen);
    for (size_t off = 0; off < len; off += 16) {
        acmGcmInc32(ctr);
        acmAes256Block(rk, ctr, blk);
        for (size_t j = 0; j < 16 && off + j < len; ++j) {
            const uint8_t c = ct[off + j];
            s[j] ^= c;
            pt[off + j] = static_cast<uint8_t>(c ^ blk[j]);
        }
        acmGhashMul(s, h);
    }
    acmGcmFinishTag(rk, h, j0, s, aadLen, len, expected);
    const bool ok = passcodeCtEqual(expected, tag, 16);
    if (!ok && len) passcodeWipe(pt, len);

    passcodeWipe(rk, sizeof(rk));
    passcodeWipe(h, sizeof(h));
    passcodeWipe(j0, sizeof(j0));
    passcodeWipe(ctr, sizeof(ctr));
    passcodeWipe(blk, sizeof(blk));
    passcodeWipe(s, sizeof(s));
    passcodeWipe(expected, sizeof(expected));
    return ok;
}

bool acmCryptoSelfTest(void)
{
    // RFC 5869 HKDF-SHA256 Test Case 1 (22B IKM, 13B salt, 10B info -> 42B OKM).
    static const uint8_t kIkm[22] = {
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
    };
    static const uint8_t kSalt[13] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c};
    static const uint8_t kInfo[10] = {0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9};
    static const uint8_t kExpectOkm[42] = {
        0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a,
        0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf,
        0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65,
    };
    uint8_t okm[42];
    if (!acmHkdfSha256(kIkm, sizeof(kIkm), kSalt, sizeof(kSalt), kInfo, sizeof(kInfo), okm, sizeof(okm)) ||
        !passcodeCtEqual(okm, kExpectOkm, sizeof(okm))) {
        return false;
    }

    // NIST SP 800-38D / McGrew AES-256-GCM Test Case 14 (16B PT, 12B IV, no AAD).
    static const uint8_t kGcmKey[32] = {};
    static const uint8_t kGcmIv[12] = {};
    static const uint8_t kGcmPt[16] = {};
    static const uint8_t kExpectCt[16] = {
        0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18,
    };
    static const uint8_t kExpectTag[16] = {
        0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19,
    };
    uint8_t ct[16], pt[16], tag[16];
    if (!acmGcmEncrypt(kGcmKey, kGcmIv, sizeof(kGcmIv), nullptr, 0, kGcmPt, sizeof(kGcmPt), ct, tag) ||
        !passcodeCtEqual(ct, kExpectCt, sizeof(ct)) ||
        !passcodeCtEqual(tag, kExpectTag, sizeof(tag)) ||
        !acmGcmDecrypt(kGcmKey, kGcmIv, sizeof(kGcmIv), nullptr, 0, ct, sizeof(ct), tag, pt) ||
        !passcodeCtEqual(pt, kGcmPt, sizeof(pt))) {
        return false;
    }
    tag[0] ^= 1;
    if (acmGcmDecrypt(kGcmKey, kGcmIv, sizeof(kGcmIv), nullptr, 0, ct, sizeof(ct), tag, pt)) return false;
    return true;
}

// ---- ACM context table & mode-2 transport unwrap ----

struct AcmDataSlot {
    uint32_t key;
    uint32_t len;
    uint8_t v[kAcmDataMaxBytes];
    bool used;
};

struct AcmCtx {
    bool used;
    uint8_t id[kAcmIdBytes];
    uint64_t serial;
    uint64_t passAtNs;
    uint64_t bioAtNs;
    uint32_t creds;
    uint32_t flags;
    AcmDataSlot data[kAcmCtxDataSlots];
    bool pwOk;
    uint32_t pwLen;
    uint8_t pw[kPasscodeMaxBytes];
};

constexpr uint32_t kAcmEnvSlots = 16;
constexpr uint32_t kAcmEnvMaxBytes = 64;
struct AcmEnvSlot {
    bool used;
    uint32_t key;
    uint32_t len;
    uint8_t v[kAcmEnvMaxBytes];
};

IOLock *gAcmLock = nullptr;
AcmCtx gAcmCtx[kAcmCtxMax] = {};
AcmCtx gAcmGlobal = {};
AcmEnvSlot gAcmEnv[kAcmEnvSlots] = {};
uint64_t gAcmSerial = 0;
uint64_t gAcmBioArmedAtNs = 0;
uint8_t gAcmBioArmedCtxId[kAcmIdBytes] = {};
bool gAcmBioArmedCtxPinned = false;
uint8_t gAcmKey13[32] = {};
bool gAcmKey13Made = false;
uint8_t gAcmGone[kAcmGoneMax][kAcmIdBytes] = {};
uint32_t gAcmGoneNext = 0;
volatile uint32_t gAcmPublished = 0;

// gAcmLock held
const uint8_t *acmKey13(void)
{
    if (!gAcmKey13Made) {
        read_random(gAcmKey13, sizeof(gAcmKey13));
        gAcmKey13Made = true;
    }
    return gAcmKey13;
}

// gAcmLock held
AcmCtx *acmCtxFind(const uint8_t *id)
{
    static const uint8_t kZeroId[kAcmIdBytes] = {};
    if (memcmp(id, kZeroId, kAcmIdBytes) == 0) return &gAcmGlobal;
    for (uint32_t i = 0; i < kAcmCtxMax; ++i) {
        if (gAcmCtx[i].used && memcmp(gAcmCtx[i].id, id, kAcmIdBytes) == 0) {
            return &gAcmCtx[i];
        }
    }
    return nullptr;
}

// gAcmLock held
AcmCtx *acmCtxNew(void)
{
    AcmCtx *c = nullptr;
    for (uint32_t i = 0; i < kAcmCtxMax && !c; ++i) {
        if (!gAcmCtx[i].used) c = &gAcmCtx[i];
    }
    if (!c) {
        c = &gAcmCtx[0];
        for (uint32_t i = 1; i < kAcmCtxMax; ++i) {
            if (gAcmCtx[i].serial < c->serial) c = &gAcmCtx[i];
        }
    }
    passcodeWipe(c, sizeof(*c));
    c->used = true;
    c->serial = ++gAcmSerial;
    read_random(c->id, kAcmIdBytes);
    c->id[0] |= 1u; // never collide with all-zero global context ID
    return c;
}

bool acmFresh(uint64_t tsNs, uint64_t nowNs)
{
    return tsNs != 0 && nowNs >= tsNs && (nowNs - tsNs) <= kAcmTtlSec * kNsecPerSec;
}

// ACMEncryptDataEx mode 2: 0x02 | IV(16B) | ciphertext | tag(16B) under HKDF-SHA256(key13, salt, "acm_transport").
// Caller may wrap using a different context's ID (including one already deleted), so try own -> live -> gGone -> zero -> none.
// gAcmLock held.
bool acmUnwrapMode2(const AcmCtx *own, const uint8_t *blob, uint32_t len,
                    uint8_t *out, uint32_t cap, uint32_t *outLen)
{
    static const uint8_t kInfo[] = "acm_transport";
    static const uint8_t kZeroId[kAcmIdBytes] = {};
    if (!blob || !out || !outLen || len < 33 || blob[0] != 2) return false;
    const uint32_t plainLen = len - 33;
    if (plainLen > cap) return false;

    uint8_t derived[32];
    const int total = static_cast<int>(kAcmCtxMax + kAcmGoneMax + 2);
    for (int i = -1; i < total; ++i) {
        const uint8_t *salt = nullptr;
        uint32_t saltLen = kAcmIdBytes;
        if (i == -1) {
            if (!own || own == &gAcmGlobal) continue;
            salt = own->id;
        } else if (i < static_cast<int>(kAcmCtxMax)) {
            if (!gAcmCtx[i].used || &gAcmCtx[i] == own) continue;
            salt = gAcmCtx[i].id;
        } else if (i < static_cast<int>(kAcmCtxMax + kAcmGoneMax)) {
            salt = gAcmGone[i - kAcmCtxMax];
            if (memcmp(salt, kZeroId, kAcmIdBytes) == 0) continue;
        } else if (i == static_cast<int>(kAcmCtxMax + kAcmGoneMax)) {
            salt = kZeroId;
        } else {
            salt = nullptr;
            saltLen = 0;
        }
        acmHkdfSha256(acmKey13(), 32, salt, saltLen, kInfo, sizeof(kInfo) - 1, derived, sizeof(derived));
        if (acmGcmDecrypt(derived, blob + 1, 16, nullptr, 0,
                          blob + 17, plainLen, blob + 17 + plainLen, out)) {
            passcodeWipe(derived, sizeof(derived));
            *outLen = plainLen;
            return true;
        }
    }
    passcodeWipe(derived, sizeof(derived));
    if (plainLen) passcodeWipe(out, plainLen);
    return false;
}

IOReturn acmHandleCommand(uint32_t cmd, uint32_t arg, const uint8_t *p, uint32_t n,
                          uint8_t *o, uint32_t ocap, uint32_t *olen)
{
    (void)arg;
    const uint64_t nowNs = aksPasscodeNowNs();
    *olen = 0;
    switch (cmd) {
    case kAcmCmdContextCreate: {
        if (ocap < kAcmIdBytes + 1) return kAcmErr;
        IOLockLock(gAcmLock);
        AcmCtx *c = acmCtxNew();
        memcpy(o, c->id, kAcmIdBytes);
        o[kAcmIdBytes] = 0;
        IOLockUnlock(gAcmLock);
        *olen = kAcmIdBytes + 1;
        return kIOReturnSuccess;
    }
    case kAcmCmdContextCreate2:
    case kAcmCmdContextCreateTracked: {
        // iOS 27 LibCall_ACMContextCreate V2 passes cmd 36 (or 52 when flags&1) expecting 21B
        // ACMHandleWithPayload: [0..15]=handle, [16]=flagByte, [17..20]=u32 payload; keep 17B compat
        // only if a legacy caller on cmd 36 asks for exactly 17 bytes.
        const uint32_t minOut = (cmd == kAcmCmdContextCreateTracked) ? kAcmHandleWithPayloadBytes : (kAcmIdBytes + 1);
        if ((n > 0 && !p) || ocap < minOut) return kAcmErr;
        if (ocap > kAcmIdBytes + 1 && ocap < kAcmHandleWithPayloadBytes) return kAcmErr;
        const uint32_t flags = (n >= 4) ? acmLe32(p) : (n >= 1 ? p[0] : 0u);
        const uint32_t rspLen = (ocap >= kAcmHandleWithPayloadBytes)
            ? kAcmHandleWithPayloadBytes
            : (kAcmIdBytes + 1);
        IOLockLock(gAcmLock);
        AcmCtx *c = acmCtxNew();
        c->flags = flags;
        memcpy(o, c->id, kAcmIdBytes);
        o[kAcmIdBytes] = 0;
        if (rspLen == kAcmHandleWithPayloadBytes) {
            acmPut32(o + kAcmIdBytes + 1, static_cast<uint32_t>(c->serial));
        }
        IOLockUnlock(gAcmLock);
        *olen = rspLen;
        return kIOReturnSuccess;
    }
    case kAcmCmdContextCreateWithExternalForm:
    case kAcmCmdContextCreateWithExternalForm2: {
        if (n < kAcmIdBytes || (ocap != 5 && ocap != 9 && ocap < kAcmIdBytes + 1)) return kAcmErr;
        IOLockLock(gAcmLock);
        AcmCtx *c = acmCtxFind(p);
        IOReturn rc = kAcmErr;
        if (c && c != &gAcmGlobal) {
            if (ocap == 5 || ocap == 9) {
                memset(o, 0, ocap);
                acmPut32(o, static_cast<uint32_t>(c->serial));
                if (ocap == 9) acmPut32(o + 5, static_cast<uint32_t>(c->serial));
                *olen = ocap;
            } else {
                memcpy(o, c->id, kAcmIdBytes);
                o[kAcmIdBytes] = 0;
                *olen = kAcmIdBytes + 1;
            }
            rc = kIOReturnSuccess;
        }
        IOLockUnlock(gAcmLock);
        return rc;
    }
    case kAcmCmdContextDelete: {
        if (n < kAcmIdBytes) return kAcmErr;
        IOLockLock(gAcmLock);
        AcmCtx *c = acmCtxFind(p);
        if (c && c != &gAcmGlobal) {
            memcpy(gAcmGone[gAcmGoneNext++ % kAcmGoneMax], c->id, kAcmIdBytes);
            passcodeWipe(c, sizeof(*c));
        }
        IOLockUnlock(gAcmLock);
        return kIOReturnSuccess;
    }
    case kAcmCmdContextGetExternalForm: {
        if (n < kAcmIdBytes) return kAcmErr;
        IOLockLock(gAcmLock);
        const bool found = acmCtxFind(p) != nullptr;
        IOLockUnlock(gAcmLock);
        return found ? kIOReturnSuccess : kAcmNotFound;
    }
    case kAcmCmdAddCredential: {
        if (n < kAcmIdBytes + kAcmCredHdrBytes) return kAcmErr;
        const uint32_t type = acmLe32(p + kAcmIdBytes);
        const uint32_t dlen = acmLe32(p + kAcmIdBytes + 0x1c);
        const uint8_t *data = p + kAcmIdBytes + kAcmCredHdrBytes;
        if (dlen > n - kAcmIdBytes - kAcmCredHdrBytes || type > kAcmCredMax) return kAcmErr;
        if (type == kAcmCredPasscodeValidated || type == kAcmCredPasscodeValidated2 ||
            type == kAcmCredDeviceRestrictedMode) {
            return kAcmErr;
        }
        if (type == kAcmCredPassphraseEntered) {
            IOLockLock(gAcmLock);
            AcmCtx *c = acmCtxFind(p);
            if (!c) {
                IOLockUnlock(gAcmLock);
                return kAcmErr;
            }
            uint8_t unwrapped[kPasscodeMaxBytes];
            uint32_t unwrappedLen = 0;
            bool hasUnwrapped = false;
            if (dlen >= 33 && dlen <= kPasscodeMaxBytes + 33 && data[0] == 2) {
                hasUnwrapped = acmUnwrapMode2(c, data, dlen, unwrapped, sizeof(unwrapped), &unwrappedLen);
            }
            IOLockUnlock(gAcmLock);

            IOReturn checkRc = kAksBadPassword;
            if (hasUnwrapped) {
                checkRc = passcodeCheckKbuf(unwrapped, unwrappedLen, false);
                passcodeWipe(unwrapped, sizeof(unwrapped));
            } else if (dlen <= kPasscodeMaxBytes) {
                checkRc = passcodeCheckKbuf(data, dlen, false);
            }

            IOLockLock(gAcmLock);
            c = acmCtxFind(p);
            if (c && checkRc == kIOReturnSuccess) {
                c->passAtNs = nowNs;
                c->creds |= (1u << kAcmCredPasscodeValidated);
            }
            IOLockUnlock(gAcmLock);
            return c ? kIOReturnSuccess : kAcmErr;
        }
        if (type == kAcmCredBiometryMatched) {
            IOLockLock(gAcmLock);
            AcmCtx *c = acmCtxFind(p);
            const bool ctxMatch = !gAcmBioArmedCtxPinned ||
                                  (memcmp(gAcmBioArmedCtxId, p, kAcmIdBytes) == 0);
            const bool armed = acmFresh(gAcmBioArmedAtNs, nowNs) &&
                               (nowNs - gAcmBioArmedAtNs) <= kAcmBioArmSec * kNsecPerSec &&
                               ctxMatch;
            if (armed && c) {
                gAcmBioArmedAtNs = 0;
                passcodeWipe(gAcmBioArmedCtxId, sizeof(gAcmBioArmedCtxId));
                gAcmBioArmedCtxPinned = false;
                c->bioAtNs = nowNs;
                c->creds |= (1u << kAcmCredBiometryMatched);
            }
            IOLockUnlock(gAcmLock);
            return (armed && c) ? kIOReturnSuccess : kAcmErr;
        }
        IOLockLock(gAcmLock);
        AcmCtx *c = acmCtxFind(p);
        if (c) c->creds |= (1u << type);
        IOLockUnlock(gAcmLock);
        return c ? kIOReturnSuccess : kAcmErr;
    }
    case kAcmCmdRemoveCredentialsByValue:
    case kAcmCmdRemoveCredentialsByType: {
        if (n < kAcmIdBytes) return kAcmErr;
        IOLockLock(gAcmLock);
        AcmCtx *c = acmCtxFind(p);
        if (c) {
            c->creds = 0;
            c->passAtNs = 0;
            c->bioAtNs = 0;
        }
        IOLockUnlock(gAcmLock);
        return kIOReturnSuccess;
    }
    case kAcmCmdVerifyPolicy: {
        if (n < kAcmIdBytes + 1) return kAcmErr;
        char pol[48];
        uint32_t pl = 0;
        while (kAcmIdBytes + pl < n && pl < sizeof(pol) - 1 &&
               p[kAcmIdBytes + pl] >= 0x20 && p[kAcmIdBytes + pl] < 0x7f) {
            pol[pl] = static_cast<char>(p[kAcmIdBytes + pl]);
            ++pl;
        }
        pol[pl] = 0;

        const bool inBackoff = passcodeInBackoff();
        IOLockLock(gAcmLock);
        AcmCtx *c = acmCtxFind(p);
        bool sat = c && !inBackoff && (acmFresh(c->passAtNs, nowNs) || acmFresh(c->bioAtNs, nowNs));
        IOLockUnlock(gAcmLock);

        if (strcmp(pol, "BiometricRatchetAuthentication") == 0) sat = true;
        if (ocap < 4 + 16 + 512) return kAcmErr;
        memset(o, 0, 4 + 16 + 512);
        acmPut32(o, sat ? 1u : 0u);
        acmPut32(o + 4, 1u); // requirement type 1 (passcode)
        acmPut32(o + 8, sat ? 1u : 0u);
        acmPut32(o + 16, 512u); // type-1 requirement payload size
        *olen = 4 + 16 + 512;
        return kIOReturnSuccess;
    }
    case kAcmCmdContextSetData:
    case kAcmCmdContextGetData: {
        if (n < kAcmIdBytes + 4) return kAcmErr;
        const uint32_t key = acmLe32(p + kAcmIdBytes);
        const uint32_t dl = n >= kAcmIdBytes + 8 ? acmLe32(p + kAcmIdBytes + 4) : 0;
        const bool sizeQuery = (cmd == kAcmCmdContextGetData) && (n > kAcmIdBytes + 4) && (p[kAcmIdBytes + 4] != 0);

        IOLockLock(gAcmLock);
        AcmCtx *c = acmCtxFind(p);
        if (!c) {
            IOLockUnlock(gAcmLock);
            return kAcmNotFound;
        }
        int slot = -1;
        int freeSlot = -1;
        for (int i = 0; i < static_cast<int>(kAcmCtxDataSlots); ++i) {
            if (c->data[i].used && c->data[i].key == key) {
                slot = i;
            } else if (!c->data[i].used && freeSlot < 0) {
                freeSlot = i;
            }
        }

        if (cmd == kAcmCmdContextSetData) {
            if (n < kAcmIdBytes + 8 || dl > kAcmDataMaxBytes || dl > n - (kAcmIdBytes + 8)) {
                IOLockUnlock(gAcmLock);
                return kAcmErr;
            }
            if (slot < 0) slot = (freeSlot >= 0) ? freeSlot : 0;
            passcodeWipe(c->data[slot].v, sizeof(c->data[slot].v));
            c->data[slot].used = true;
            c->data[slot].key = key;
            c->data[slot].len = dl;
            if (dl) memcpy(c->data[slot].v, p + kAcmIdBytes + 8, dl);
            if ((key & 0xffffu) == 7u) {
                passcodeWipe(c->pw, sizeof(c->pw));
                c->pwOk = false;
                c->pwLen = 0;
                if (dl == 0) {
                    c->pwOk = true;
                } else if (acmUnwrapMode2(c, c->data[slot].v, dl, c->pw, sizeof(c->pw), &c->pwLen)) {
                    c->pwOk = true;
                }
            }
            IOLockUnlock(gAcmLock);
            return kIOReturnSuccess;
        }

        if (slot < 0 && (key & 0xffffu) == 13u) {
            slot = (freeSlot >= 0) ? freeSlot : 0;
            c->data[slot].used = true;
            c->data[slot].key = 13u;
            c->data[slot].len = 32u;
            memcpy(c->data[slot].v, acmKey13(), 32u);
        }

        // Short key-7 read (< 16 bytes after id16) returns unwrapped passcode (e.g. profiled password policy check);
        // longer key-7 read returns the mode-2 wrapped blob (e.g. coreauthd forwarding to Preferences).
        if (slot >= 0 && (key & 0xffffu) == 7u && n < kAcmIdBytes + 16 &&
            c->data[slot].len >= 33 && c->data[slot].v[0] == 2) {
            if (!c->pwOk) {
                IOLockUnlock(gAcmLock);
                return kAcmErr;
            }
            const uint32_t plainLen = c->pwLen;
            bool copied = false;
            if (sizeQuery) {
                if (ocap >= 4) {
                    acmPut32(o, plainLen);
                    *olen = 4;
                    copied = true;
                }
            } else if (ocap >= plainLen) {
                if (plainLen) memcpy(o, c->pw, plainLen);
                *olen = plainLen;
                copied = true;
            }
            IOLockUnlock(gAcmLock);
            return copied ? kIOReturnSuccess : kAcmNotFound;
        }

        if (sizeQuery && ocap >= 4) {
            acmPut32(o, slot >= 0 ? c->data[slot].len : 0u);
            *olen = 4;
            IOLockUnlock(gAcmLock);
            return kIOReturnSuccess;
        }
        if (slot < 0 || ocap < c->data[slot].len) {
            IOLockUnlock(gAcmLock);
            return kAcmNotFound;
        }
        if (c->data[slot].len) memcpy(o, c->data[slot].v, c->data[slot].len);
        *olen = c->data[slot].len;
        IOLockUnlock(gAcmLock);
        return kIOReturnSuccess;
    }
    case kAcmCmdGetEnvironmentVariable: {
        if (n < 4 || !p) return kAcmErr;
        const uint32_t key = acmLe32(p);
        if (key == 0x45u) {
            if (ocap < 26) return kAcmErr;
            uint32_t used = 0;
            IOLockLock(gAcmLock);
            for (uint32_t i = 0; i < kAcmCtxMax; ++i) {
                if (gAcmCtx[i].used) ++used;
            }
            IOLockUnlock(gAcmLock);
            memset(o, 0, 26);
            o[0] = static_cast<uint8_t>(kAcmCtxMax);
            o[2] = 16;
            o[6] = static_cast<uint8_t>(used);
            *olen = 26;
            return kIOReturnSuccess;
        }
        IOLockLock(gAcmLock);
        for (uint32_t i = 0; i < kAcmEnvSlots; ++i) {
            if (gAcmEnv[i].used && gAcmEnv[i].key == key) {
                if (ocap < gAcmEnv[i].len) {
                    IOLockUnlock(gAcmLock);
                    return kAcmErr;
                }
                if (gAcmEnv[i].len) memcpy(o, gAcmEnv[i].v, gAcmEnv[i].len);
                *olen = gAcmEnv[i].len;
                IOLockUnlock(gAcmLock);
                return kIOReturnSuccess;
            }
        }
        IOLockUnlock(gAcmLock);
        return kAcmNotFound;
    }
    case kAcmCmdKernelControl:
    case kAcmCmdKernDoubleClickNotify:
        return kIOReturnSuccess;
    case kAcmCmdSetEnvironmentVariable: {
        if (n < 4 || !p) return kAcmErr;
        const uint32_t key = acmLe32(p);
        const uint32_t vlen = n - 4;
        if (vlen > kAcmEnvMaxBytes) return kAcmErr;
        IOLockLock(gAcmLock);
        int slot = -1;
        int freeSlot = -1;
        for (uint32_t i = 0; i < kAcmEnvSlots; ++i) {
            if (gAcmEnv[i].used && gAcmEnv[i].key == key) {
                slot = static_cast<int>(i);
            } else if (!gAcmEnv[i].used && freeSlot < 0) {
                freeSlot = static_cast<int>(i);
            }
        }
        if (vlen == 0) {
            if (slot >= 0) passcodeWipe(&gAcmEnv[slot], sizeof(gAcmEnv[slot]));
            IOLockUnlock(gAcmLock);
            return kIOReturnSuccess;
        }
        if (slot < 0) slot = (freeSlot >= 0) ? freeSlot : 0;
        passcodeWipe(&gAcmEnv[slot], sizeof(gAcmEnv[slot]));
        gAcmEnv[slot].used = true;
        gAcmEnv[slot].key = key;
        gAcmEnv[slot].len = vlen;
        memcpy(gAcmEnv[slot].v, p + 4, vlen);
        IOLockUnlock(gAcmLock);
        return kIOReturnSuccess;
    }
    case kAcmCmdTRMLoadState: {
        if (n > 0 && !p) return kAcmErr;
        // Unlocked / unrestricted TRM state: zeroed state bytes up to caller struct (max 64B).
        const uint32_t rspLen = (ocap <= 64u) ? ocap : 16u;
        if (rspLen) memset(o, 0, rspLen);
        *olen = rspLen;
        return kIOReturnSuccess;
    }
    case kAcmCmdSEPControl: {
        const uint32_t dl = (n >= 24) ? acmLe32(p + 20) : 0;
        const uint32_t w0 = (n >= 28) ? acmLe32(p + 24) : 0;
        const uint32_t w1 = (n >= 32) ? acmLe32(p + 28) : 0;
        if (dl == 12 && n >= 36 && w0 == 1 && w1 == 2 && ocap >= 4 + 512) {
            memset(o, 0, 4 + 512);
            acmPut32(o, 512u);
            *olen = 4 + 512;
            return kIOReturnSuccess;
        }
        return kAcmErr;
    }
    case kAcmCmdGetAclAuthMethod:
    case kAcmCmdGlobalContextCredentialGetProperty:
    case kAcmCmdContextCredentialGetProperty:
    case kAcmCmdContextGetInfo:
    case kAcmCmdPublishTrustedAccessories:
    case kAcmCmdContextLoadFromImage:
    case kAcmCmdContextUnloadToImage:
    default:
        return kAcmErr;
    }
}

#if defined(ONEIOS_HOST_TEST)
using AcmMemoryDescriptor = Descriptor;
#else
using AcmMemoryDescriptor = IOMemoryDescriptor;
#endif

bool acmReadDescOrBuf(AcmMemoryDescriptor *desc, const void *ptr, uint32_t len, uint8_t *dst)
{
    if (desc) {
        if (len == 0) return true;
        if (desc->prepare() != kIOReturnSuccess) return false;
        const IOByteCount k = desc->readBytes(0, dst, len);
        desc->complete();
        return k == len;
    }
    if (len && !ptr) return false;
    if (len) memcpy(dst, ptr, len);
    return true;
}

bool acmWriteDescOrBuf(AcmMemoryDescriptor *desc, void *ptr, uint32_t *sizeOut, const uint8_t *src, uint32_t len)
{
    if (desc) {
        if (len) {
            if (desc->prepare() != kIOReturnSuccess) return false;
            const IOByteCount k = desc->writeBytes(0, src, len);
            desc->complete();
            if (k != len) return false;
        }
        if (sizeOut) *sizeOut = len;
        return true;
    }
    if (len && !ptr) return false;
    if (len) memcpy(ptr, src, len);
    if (sizeOut) *sizeOut = len;
    return true;
}

IOReturn acmRunPacket(AcmMemoryDescriptor *inDesc, const void *inPtr, IOByteCount inLen64,
                      AcmMemoryDescriptor *outDesc, void *outPtr, IOByteCount outCap64,
                      uint32_t *outSizeSlot, uint32_t *outCmd)
{
    if (inLen64 < kAcmHdrBytes || inLen64 > kAcmIoMax || outCap64 > kAcmIoMax) return kAcmErr;

    const uint32_t inLen = static_cast<uint32_t>(inLen64);
    const uint32_t outCap = static_cast<uint32_t>(outCap64);
    if (outCap && !outDesc && !outPtr) return kAcmErr;

#if defined(ONEIOS_HOST_TEST)
    uint8_t *inBuf = new uint8_t[inLen];
    uint8_t *outBuf = outCap ? new uint8_t[outCap]() : nullptr;
#else
    uint8_t *inBuf = static_cast<uint8_t *>(IOMallocData(inLen));
    uint8_t *outBuf = outCap ? static_cast<uint8_t *>(IOMallocZeroData(outCap)) : nullptr;
    if (!inBuf || (outCap && !outBuf)) {
        if (inBuf) IOFreeData(inBuf, inLen);
        if (outBuf) IOFreeData(outBuf, outCap);
        return kIOReturnNoMemory;
    }
#endif

    IOReturn rc = kAcmErr;
    uint32_t olen = 0;
    if (!acmReadDescOrBuf(inDesc, inPtr, inLen, inBuf)) {
        rc = kAcmErr;
    } else if (acmLe32(inBuf) != kAcmMagic) {
        rc = kAcmErr;
    } else {
        const uint32_t cmd = inBuf[4];
        const uint32_t arg = inBuf[6];
        if (outCmd) *outCmd = cmd;
        rc = acmHandleCommand(cmd, arg, inBuf + kAcmHdrBytes, inLen - kAcmHdrBytes, outBuf, outCap, &olen);
        if (olen > outCap || !acmWriteDescOrBuf(outDesc, outPtr, outSizeSlot, outBuf, olen)) {
            rc = kAcmErr;
        }
    }

    passcodeWipe(inBuf, inLen);
    if (outBuf) passcodeWipe(outBuf, outCap);
#if defined(ONEIOS_HOST_TEST)
    delete[] inBuf;
    delete[] outBuf;
#else
    IOFreeData(inBuf, inLen);
    if (outBuf) IOFreeData(outBuf, outCap);
#endif
    return rc;
}

bool acmIsPlatformPerformCmd(const char *fn)
{
    return fn && (strcmp(fn, "performCommandV3") == 0 ||
                  strcmp(fn, "performCommandV2") == 0 ||
                  strcmp(fn, "performCommand") == 0);
}

// Shared externalMethod entry point (gated BEFORE evaluating/dereferencing caller args or descriptors).
IOReturn acmDispatchExternalMethod(uint32_t selector, IOExternalMethodArguments *args, uint32_t *outCmd)
{
    if (outCmd) *outCmd = 0;
    if (!oneios_aks_passcode_enabled()) return kAksNotPermitted;
    if (!gAcmLock) return kIOReturnNotReady;
    if (!args) return kIOReturnBadArgument;

    if (selector == 1 || selector == 2) {
        if (args->scalarOutputCount && !args->scalarOutput) return kIOReturnBadArgument;
        for (uint32_t i = 0; i < args->scalarOutputCount; ++i) {
            args->scalarOutput[i] = 0;
        }
        return kIOReturnSuccess;
    }
    if (selector != 0) return kAksUnsupportedSel;

    const IOByteCount inLen64 = args->structureInputDescriptor
        ? args->structureInputDescriptor->getLength()
        : args->structureInputSize;
    const IOByteCount outCap64 = args->structureOutputDescriptor
        ? args->structureOutputDescriptor->getLength()
        : args->structureOutputSize;
    uint32_t *outSizeSlot = args->structureOutputDescriptor
        ? &args->structureOutputDescriptorSize
        : &args->structureOutputSize;

    return acmRunPacket(args->structureInputDescriptor, args->structureInput, inLen64,
                        args->structureOutputDescriptor, args->structureOutput, outCap64,
                        outSizeSlot, outCmd);
}

// Shared IOService::callPlatformFunction entry for in-kernel ACMKernelLib callers (AMFI, AppleLockdownMode).
// Gated BEFORE evaluating or dereferencing caller descriptors or lengths.
IOReturn acmDispatchPlatformCommand(const char *fnName, AcmMemoryDescriptor *mdIn,
                                    AcmMemoryDescriptor *mdOut, uint32_t *outLenPtr, uint32_t *outCmd)
{
    if (outCmd) *outCmd = 0;
    if (!oneios_aks_passcode_enabled()) return kAksNotPermitted;
    if (!gAcmLock) return kIOReturnNotReady;
    if (!acmIsPlatformPerformCmd(fnName)) return kIOReturnUnsupported;
    if (!mdIn) return kIOReturnBadArgument;

    const IOByteCount inLen64 = mdIn->getLength();
    IOByteCount outCap64 = mdOut ? mdOut->getLength() : 0;
    if (mdOut && outLenPtr && *outLenPtr < outCap64) {
        outCap64 = *outLenPtr;
    }
    return acmRunPacket(mdIn, nullptr, inLen64, mdOut, nullptr, outCap64, outLenPtr, outCmd);
}

// Returns 1 when resolved into buf/len, 0 when buf is not an active ACM context ID,
// -1 when buf names an active ACM context whose wrapped key-7 passcode could not be unwrapped.
int acmResolveSecretStatus(uint8_t *buf, uint32_t *len, uint32_t cap)
{
    static const uint8_t kZeroId[kAcmIdBytes] = {};
    if (!oneios_aks_passcode_enabled() || !gAcmLock || !buf || !len || *len != kAcmIdBytes) return 0;
    if (memcmp(buf, kZeroId, kAcmIdBytes) == 0) return 0;

    IOLockLock(gAcmLock);
    AcmCtx *c = acmCtxFind(buf);
    if (!c || c == &gAcmGlobal) {
        IOLockUnlock(gAcmLock);
        return 0;
    }
    int k7 = -1;
    for (int i = 0; i < static_cast<int>(kAcmCtxDataSlots); ++i) {
        if (c->data[i].used && (c->data[i].key & 0xffffu) == 7u) k7 = i;
    }
    uint32_t outLen = 0;
    int status = 1;
    if (k7 >= 0) {
        if (c->pwOk && c->pwLen <= cap) {
            outLen = c->pwLen;
            if (outLen) memcpy(buf, c->pw, outLen);
        } else if (c->data[k7].len <= cap && !(c->data[k7].len > 0 && c->data[k7].v[0] == 2)) {
            outLen = c->data[k7].len;
            if (outLen) memcpy(buf, c->data[k7].v, outLen);
        } else {
            status = -1;
        }
    }
    IOLockUnlock(gAcmLock);

    if (status == 1) {
        if (outLen < kAcmIdBytes) passcodeWipe(buf + outLen, kAcmIdBytes - outLen);
        *len = outLen;
    }
    return status;
}

bool acmContextHasFreshBiometry(const uint8_t *ctxId, uint64_t nowNs)
{
    static const uint8_t kZeroId[kAcmIdBytes] = {};
    if (!oneios_aks_passcode_enabled() || !gAcmLock || !ctxId) return false;
    if (memcmp(ctxId, kZeroId, kAcmIdBytes) == 0) return false;
    IOLockLock(gAcmLock);
    AcmCtx *c = acmCtxFind(ctxId);
    const bool ok = c && c != &gAcmGlobal &&
                    (c->creds & (1u << kAcmCredBiometryMatched)) != 0 &&
                    acmFresh(c->bioAtNs, nowNs);
    IOLockUnlock(gAcmLock);
    return ok;
}

bool acmInitState(void)
{
    if (!oneios_aks_passcode_enabled()) return false;
    if (!acmCryptoSelfTest()) return false;
    if (!gAcmLock) {
        gAcmLock = IOLockAlloc();
        if (!gAcmLock) return false;
    }
    IOLockLock(gAcmLock);
    passcodeWipe(gAcmCtx, sizeof(gAcmCtx));
    passcodeWipe(&gAcmGlobal, sizeof(gAcmGlobal));
    passcodeWipe(gAcmEnv, sizeof(gAcmEnv));
    passcodeWipe(gAcmGone, sizeof(gAcmGone));
    passcodeWipe(gAcmKey13, sizeof(gAcmKey13));
    passcodeWipe(gAcmBioArmedCtxId, sizeof(gAcmBioArmedCtxId));
    gAcmSerial = 0;
    gAcmBioArmedAtNs = 0;
    gAcmBioArmedCtxPinned = false;
    gAcmKey13Made = false;
    gAcmGoneNext = 0;
    IOLockUnlock(gAcmLock);
    return true;
}
} // namespace

extern "C" bool oneios_acm_resolve_secret(uint8_t *buf, uint32_t *len, uint32_t cap)
{
    if (!oneios_aks_passcode_enabled()) return false;
    return acmResolveSecretStatus(buf, len, cap) == 1;
}

extern "C" bool oneios_acm_arm_biometry(const uint8_t *ctx_id)
{
    if (!oneios_aks_passcode_enabled() || !gAcmLock) return false;
    const uint64_t nowNs = aksPasscodeNowNs();
    IOLockLock(gAcmLock);
    passcodeWipe(gAcmBioArmedCtxId, sizeof(gAcmBioArmedCtxId));
    if (ctx_id) {
        memcpy(gAcmBioArmedCtxId, ctx_id, kAcmIdBytes);
        gAcmBioArmedCtxPinned = true;
    } else {
        gAcmBioArmedCtxPinned = false;
    }
    gAcmBioArmedAtNs = nowNs ? nowNs : 1ULL;
    IOLockUnlock(gAcmLock);
    return true;
}

#if !defined(ONEIOS_HOST_TEST)
class AppleCredentialManager : public IOService {
    OSDeclareDefaultStructors(AppleCredentialManager);
public:
    bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
    IOReturn callPlatformFunction(const OSSymbol *functionName, bool waitForFunction,
                                  void *param1, void *param2, void *param3, void *param4) APPLE_KEXT_OVERRIDE;
    IOReturn callPlatformFunction(const char *functionName, bool waitForFunction,
                                  void *param1, void *param2, void *param3, void *param4) APPLE_KEXT_OVERRIDE;
    IOReturn newUserClient(task_t owningTask, void *securityID, UInt32 type,
                           OSDictionary *properties, IOUserClient **handler) APPLE_KEXT_OVERRIDE;
    IOReturn newUserClient(task_t owningTask, void *securityID, UInt32 type,
                           IOUserClient **handler) APPLE_KEXT_OVERRIDE;
};
OSDefineMetaClassAndStructors(AppleCredentialManager, IOService);

static void acmLogCmdFailure(const char *tag, uint32_t cmd, IOReturn rc)
{
    if (rc == kIOReturnSuccess || cmd == kAcmCmdAddCredential) return;
    static uint32_t gAcmErrLogged[64];
    const uint32_t n = (cmd < 64) ? __atomic_fetch_add(&gAcmErrLogged[cmd], 1, __ATOMIC_RELAXED) : 0;
    if (cmd >= 64 || n < 8 || (n % 256) == 0) {
        char name[32] = "";
        proc_selfname(name, sizeof(name));
        IOLog("oneios-acm: %s %s cmd %u(%s) -> 0x%x\n", name, tag, cmd, acmCmdName(cmd), static_cast<uint32_t>(rc));
    }
}

class AppleCredentialManagerUserClient : public IOUserClient {
    OSDeclareDefaultStructors(AppleCredentialManagerUserClient);
public:
    IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *dispatch, OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};
OSDefineMetaClassAndStructors(AppleCredentialManagerUserClient, IOUserClient);

bool AppleCredentialManager::start(IOService *provider)
{
    if (!oneios_aks_passcode_enabled()) return false;
    if (!IOService::start(provider)) return false;
    setName("AppleCredentialManager");
    setProperty("IOUserClientClass", "AppleCredentialManagerUserClient");
    setProperty("OneiOSCredentialManager", true);
    return true;
}

IOReturn AppleCredentialManager::callPlatformFunction(const OSSymbol *functionName, bool waitForFunction,
                                                      void *param1, void *param2, void *param3, void *param4)
{
    if (!oneios_aks_passcode_enabled()) {
        return IOService::callPlatformFunction(functionName, waitForFunction, param1, param2, param3, param4);
    }
    const char *fn = functionName ? functionName->getCStringNoCopy() : nullptr;
    if (acmIsPlatformPerformCmd(fn)) {
        return callPlatformFunction(fn, waitForFunction, param1, param2, param3, param4);
    }
    return IOService::callPlatformFunction(functionName, waitForFunction, param1, param2, param3, param4);
}

IOReturn AppleCredentialManager::callPlatformFunction(const char *functionName, bool waitForFunction,
                                                      void *param1, void *param2, void *param3, void *param4)
{
    if (!oneios_aks_passcode_enabled()) {
        return IOService::callPlatformFunction(functionName, waitForFunction, param1, param2, param3, param4);
    }
    if (!acmIsPlatformPerformCmd(functionName)) {
        return IOService::callPlatformFunction(functionName, waitForFunction, param1, param2, param3, param4);
    }
    (void)waitForFunction;
    (void)param4;
    uint32_t cmd = 0;
    const IOReturn rc = acmDispatchPlatformCommand(
        functionName,
        static_cast<IOMemoryDescriptor *>(param1),
        static_cast<IOMemoryDescriptor *>(param2),
        static_cast<uint32_t *>(param3),
        &cmd);
    acmLogCmdFailure("kern", cmd, rc);
    return rc;
}

IOReturn AppleCredentialManager::newUserClient(task_t owningTask, void *securityID, UInt32 type,
                                               OSDictionary *properties, IOUserClient **handler)
{
    if (!oneios_aks_passcode_enabled()) return kAksNotPermitted;
    if (!handler) return kIOReturnBadArgument;
    *handler = nullptr;
    AppleCredentialManagerUserClient *client = OSTypeAlloc(AppleCredentialManagerUserClient);
    if (!client || !client->initWithTask(owningTask, securityID, type, properties)) {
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

IOReturn AppleCredentialManager::newUserClient(task_t owningTask, void *securityID, UInt32 type,
                                               IOUserClient **handler)
{
    if (!oneios_aks_passcode_enabled()) return kAksNotPermitted;
    return newUserClient(owningTask, securityID, type, nullptr, handler);
}

IOReturn AppleCredentialManagerUserClient::clientClose(void)
{
    terminate();
    return kIOReturnSuccess;
}

IOReturn AppleCredentialManagerUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                                                        IOExternalMethodDispatch *, OSObject *, void *)
{
    if (!oneios_aks_passcode_enabled()) return kAksNotPermitted;
    uint32_t cmd = 0;
    const IOReturn rc = acmDispatchExternalMethod(selector, args, &cmd);
    if (selector == 0) {
        acmLogCmdFailure("sel 0", cmd, rc);
    }
    return rc;
}

bool oneios_acm_start(void)
{
    if (!oneios_aks_passcode_enabled()) return false;
    if (!OSCompareAndSwap(0, 1, reinterpret_cast<volatile UInt32 *>(&gAcmPublished))) return true;
    const OSSymbol *svcSym = OSSymbol::withCString("AppleCredentialManager");
    const bool taken = svcSym && OSMetaClass::getMetaClassWithName(svcSym);
    OSSafeReleaseNULL(svcSym);
    if (taken) {
        IOLog("oneios-acm: AppleCredentialManager class already exists: not started\n");
        return false;
    }
    void *module = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!module) return false;
    oneios_late_init_acm();
    const OSReturn postStatus = OSMetaClass::postModLoad(module);
    if (postStatus != kOSReturnSuccess) {
        IOLog("oneios-acm: AppleCredentialManager classes did not register (0x%x)\n", postStatus);
        return false;
    }
    if (!acmInitState()) {
        IOLog("oneios-acm: HKDF/AES-GCM crypto self-test failed\n");
        return false;
    }
    IOService *resources = IOService::getResourceService();
    AppleCredentialManager *svc = OSTypeAlloc(AppleCredentialManager);
    if (!svc || !resources || !svc->init() || !svc->attach(resources)) {
        OSSafeReleaseNULL(svc);
        IOLog("oneios-acm: AppleCredentialManager alloc/attach failed\n");
        return false;
    }
    if (!svc->start(resources)) {
        svc->detach(resources);
        svc->release();
        IOLog("oneios-acm: AppleCredentialManager start failed\n");
        return false;
    }
    svc->registerService();
    svc->release();
    IOLog("oneios-acm: AppleCredentialManager started (opt-in passcode active)\n");
    return true;
}
#endif // !ONEIOS_HOST_TEST
