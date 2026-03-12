package com.example.demo.service.awssdkv2;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

public class AwsEsdkHeaderParser {

    // Algorithm Suite IDs (2 bytes) — theo AWS Encryption SDK spec
    private static final Map<Integer, String> ALGORITHM_NAMES = Map.of(
        0x0578, "AES_256_GCM_HKDF_SHA512_COMMIT_KEY",           // v2, no signing
        0x0546, "AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384",// v2, with signing
        0x0378, "AES_256_GCM_IV12_TAG16_HKDF_SHA384_ECDSA_P384",// v1
        0x0346, "AES_256_GCM_IV12_TAG16_HKDF_SHA256_ECDSA_P256",// v1
        0x0214, "AES_256_GCM_IV12_TAG16_HKDF_SHA256",           // v1, no signing
        0x0178, "AES_256_GCM_IV12_TAG16_NO_KDF"                 // v1, legacy
    );

    public record EncryptedDataKey(
        String keyProviderId,
        String keyProviderInfo,
        byte[] encryptedKeyBytes
    ) {}

    public record EsdkHeader(
        int version,                          // 1 hoặc 2
        String algorithmSuite,                // tên algorithm
        int algorithmId,                      // raw hex ID
        byte[] messageId,                     // 16 bytes (v1) hoặc 32 bytes (v2)
        Map<String, String> encryptionContext,// AAD key-value pairs
        int encryptedDataKeyCount,
        java.util.List<EncryptedDataKey> encryptedDataKeys,
        String contentType,                   // FRAMED hoặc NON_FRAMED
        int frameLength,                      // bytes per frame
        byte[] commitmentKey                  // 32 bytes, chỉ có ở v2
    ) {}

    /**
     * Parse header từ Base64 ciphertext của AWS Encryption SDK.
     * Không cần KMS, không cần decrypt — chỉ đọc metadata.
     */
    public static EsdkHeader parseHeader(String base64Ciphertext) {
        byte[] raw = Base64.getDecoder().decode(base64Ciphertext);
        ByteBuffer buf = ByteBuffer.wrap(raw);

        // ── Version (1 byte) ──────────────────────────────────────
        int version = Byte.toUnsignedInt(buf.get());

        if (version == 1) {
            return parseV1(buf);
        } else if (version == 2) {
            return parseV2(buf);
        } else {
            throw new IllegalArgumentException("Unknown message format version: " + version);
        }
    }

    // ── Message Format Version 1 ─────────────────────────────────
    // [version:1][type:1][algorithmId:2][messageId:16][aadLen:2][aad...][edkCount:2][edks...][contentType:1][reserved:4][ivLen:1][frameLen:4]
    private static EsdkHeader parseV1(ByteBuffer buf) {
        buf.get();                                        // type (1 byte) — luôn là 0x80
        int algorithmId = Short.toUnsignedInt(buf.getShort());

        byte[] messageId = new byte[16];
        buf.get(messageId);

        Map<String, String> encCtx = parseEncryptionContext(buf);
        java.util.List<EncryptedDataKey> edks = parseEncryptedDataKeys(buf);

        int contentTypeByte = Byte.toUnsignedInt(buf.get());
        String contentType = contentTypeByte == 2 ? "FRAMED" : "NON_FRAMED";

        buf.getInt();                                     // reserved (4 bytes, always 0)
        buf.get();                                        // ivLen (1 byte)
        int frameLength = buf.getInt();

        return new EsdkHeader(1,
            ALGORITHM_NAMES.getOrDefault(algorithmId, "UNKNOWN_0x" + Integer.toHexString(algorithmId)),
            algorithmId, messageId, encCtx, edks.size(), edks, contentType, frameLength, null);
    }

    // ── Message Format Version 2 ─────────────────────────────────
    // [version:1][algorithmId:2][messageId:32][aadLen:2][aad...][edkCount:2][edks...][contentType:1][frameLen:4][algorithmSuiteData:32]
    private static EsdkHeader parseV2(ByteBuffer buf) {
        int algorithmId = Short.toUnsignedInt(buf.getShort());

        byte[] messageId = new byte[32];                  // v2 dùng 256-bit message ID
        buf.get(messageId);

        Map<String, String> encCtx = parseEncryptionContext(buf);
        java.util.List<EncryptedDataKey> edks = parseEncryptedDataKeys(buf);

        int contentTypeByte = Byte.toUnsignedInt(buf.get());
        String contentType = contentTypeByte == 2 ? "FRAMED" : "NON_FRAMED";

        int frameLength = buf.getInt();

        // Algorithm Suite Data = commitment key (32 bytes, chỉ ở v2)
        byte[] commitmentKey = new byte[32];
        buf.get(commitmentKey);

        return new EsdkHeader(2,
            ALGORITHM_NAMES.getOrDefault(algorithmId, "UNKNOWN_0x" + Integer.toHexString(algorithmId)),
            algorithmId, messageId, encCtx, edks.size(), edks, contentType, frameLength, commitmentKey);
    }

    // ── Parse Encryption Context (AAD) ───────────────────────────
    private static Map<String, String> parseEncryptionContext(ByteBuffer buf) {
        int aadLength = Short.toUnsignedInt(buf.getShort());
        Map<String, String> ctx = new LinkedHashMap<>();
        if (aadLength == 0) return ctx;

        int kvPairCount = Short.toUnsignedInt(buf.getShort());
        for (int i = 0; i < kvPairCount; i++) {
            int keyLen = Short.toUnsignedInt(buf.getShort());
            byte[] keyBytes = new byte[keyLen];
            buf.get(keyBytes);

            int valLen = Short.toUnsignedInt(buf.getShort());
            byte[] valBytes = new byte[valLen];
            buf.get(valBytes);

            ctx.put(new String(keyBytes, StandardCharsets.UTF_8),
                    new String(valBytes, StandardCharsets.UTF_8));
        }
        return ctx;
    }

    // ── Parse Encrypted Data Keys ────────────────────────────────
    private static java.util.List<EncryptedDataKey> parseEncryptedDataKeys(ByteBuffer buf) {
        int edkCount = Short.toUnsignedInt(buf.getShort());
        var edks = new java.util.ArrayList<EncryptedDataKey>(edkCount);

        for (int i = 0; i < edkCount; i++) {
            int providerIdLen = Short.toUnsignedInt(buf.getShort());
            byte[] providerIdBytes = new byte[providerIdLen];
            buf.get(providerIdBytes);

            int providerInfoLen = Short.toUnsignedInt(buf.getShort());
            byte[] providerInfoBytes = new byte[providerInfoLen];
            buf.get(providerInfoBytes);

            int encKeyLen = Short.toUnsignedInt(buf.getShort());
            byte[] encKeyBytes = new byte[encKeyLen];
            buf.get(encKeyBytes);

            edks.add(new EncryptedDataKey(
                new String(providerIdBytes, StandardCharsets.UTF_8),
                new String(providerInfoBytes, StandardCharsets.UTF_8),
                encKeyBytes
            ));
        }
        return edks;
    }

    // ── Pretty Print ─────────────────────────────────────────────
    public static void printHeader(EsdkHeader h) {
        System.out.println("=== AWS ESDK Message Header ===");
        System.out.println("Version         : " + h.version());
        System.out.println("Algorithm       : " + h.algorithmSuite());
        System.out.printf ("Algorithm ID    : 0x%04X%n", h.algorithmId());
        System.out.println("Message ID      : " + HexFormat.of().formatHex(h.messageId()));
        System.out.println("Content Type    : " + h.contentType());
        System.out.println("Frame Length    : " + h.frameLength() + " bytes");
        System.out.println("EDK Count       : " + h.encryptedDataKeyCount());

        h.encryptedDataKeys().forEach((edk) -> {
            System.out.println("  ├ Provider ID  : " + edk.keyProviderId());
            System.out.println("  ├ Key Info     : " + edk.keyProviderInfo()); // chứa KMS Key ARN
            System.out.println("  └ Enc Key Size : " + edk.encryptedKeyBytes().length + " bytes");
        });

        System.out.println("Encryption Ctx  : " + h.encryptionContext());

        if (h.commitmentKey() != null) {
            System.out.println("Commitment Key  : " + HexFormat.of().formatHex(h.commitmentKey()));
        }
    }
}


// **Output mẫu:**
// ```
// === AWS ESDK Message Header ===
// Version         : 2
// Algorithm       : AES_256_GCM_HKDF_SHA512_COMMIT_KEY
// Algorithm ID    : 0x0578
// Message ID      : 122747eb21dfe39b38631c617fad7340cc621a3032a11cc3216d0204fd148459
// Content Type    : FRAMED
// Frame Length    : 4096 bytes
// EDK Count       : 1
//   ├ Provider ID  : aws-kms
//   ├ Key Info     : arn:aws:kms:ap-southeast-1:123456789012:key/your-key-id
//   └ Enc Key Size : 184 bytes
// Encryption Ctx  : {purpose=user-data-encryption}
// Commitment Key  : a3f1bc...