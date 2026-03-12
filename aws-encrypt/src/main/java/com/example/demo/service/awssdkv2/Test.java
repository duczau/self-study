package com.example.demo.service.awssdkv2;
import com.amazonaws.encryptionsdk.AwsCrypto;
import com.amazonaws.encryptionsdk.CommitmentPolicy;
import com.amazonaws.encryptionsdk.CryptoAlgorithm;
import com.amazonaws.encryptionsdk.CryptoResult;
import software.amazon.cryptography.materialproviders.IKeyring;
import software.amazon.cryptography.materialproviders.MaterialProviders;
import software.amazon.cryptography.materialproviders.model.CreateAwsKmsKeyringInput;
import software.amazon.cryptography.materialproviders.model.MaterialProvidersConfig;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;

public class Test {
    
    // --- Demo ---
    public static void main(String[] args) throws Exception {
        String keyArn = "arn....";
        String region = "ap-southeast-1";
        Map<String, String> ctx = Collections.singletonMap("purpose", "user-data-encryption");

        String encrypted = encrypt(keyArn, region, "Hello, World!".getBytes(StandardCharsets.UTF_8), ctx);
        System.out.println("Encrypted (Base64): " + encrypted);

        byte[] decrypted = decrypt(keyArn, region, encrypted, ctx);
        System.out.println("Decrypted: " + new String(decrypted, StandardCharsets.UTF_8));

        AwsEsdkHeaderParser.printHeader(AwsEsdkHeaderParser.parseHeader(encrypted));
        // System.out.println("Header: " + new String(decrypted, StandardCharsets.UTF_8));
    }

    /**
     * Mã hóa AES-256-GCM với envelope encryption sử dụng AWS Encryption SDK v3.
     *
     * SDK tự động xử lý:
     *   - Sinh DEK (Data Encryption Key) ngẫu nhiên
     *   - Mã hóa DEK bằng KMS CMK (envelope)
     *   - AES-256-GCM + HKDF key derivation + key commitment
     *   - Đóng gói header + encryptedDEK + ciphertext thành 1 message
     *
     * @param keyArn   KMS Key ARN
     * @param region   AWS Region (vd: "ap-southeast-1")
     * @param plaintext dữ liệu cần mã hóa
     * @param encryptionContext metadata gắn kèm (AAD), không bí mật nhưng bắt buộc khi decrypt
     * @return Base64-encoded encrypted message (header + encrypted DEK + ciphertext)
     */
    public static String encrypt(String keyArn,
                                 String region,
                                 byte[] plaintext,
                                 Map<String, String> encryptionContext) {
        // 1. Tạo KMS client (AWS SDK v2)
        KmsClient kmsClient = KmsClient.builder()
                .region(Region.of(region))
                .build();

        // 2. Tạo KMS Keyring từ AWS Cryptographic Material Providers Library
        MaterialProviders materialProviders = MaterialProviders.builder()
                .MaterialProvidersConfig(MaterialProvidersConfig.builder().build())
                .build();

        IKeyring kmsKeyring = materialProviders.CreateAwsKmsKeyring(
                CreateAwsKmsKeyringInput.builder()
                        .kmsClient(kmsClient)
                        .kmsKeyId(keyArn)
                        .build()
        );

        // 3. Khởi tạo AWS Encryption SDK
        //    ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY: AES-256-GCM + HKDF + key commitment (không có ECDSA signing)
        //    Dùng bản không signing để decrypt nhanh hơn khi cả encrypt/decrypt đều trong cùng trust boundary
        AwsCrypto awsCrypto = AwsCrypto.builder()
                .withCommitmentPolicy(CommitmentPolicy.RequireEncryptRequireDecrypt)
                .withEncryptionAlgorithm(CryptoAlgorithm.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY)
                .build();

        // 4. Mã hóa — SDK tự sinh DEK, wrap bằng KMS, đóng gói toàn bộ vào 1 encrypted message
        CryptoResult<byte[], ?> result = awsCrypto.encryptData(kmsKeyring, plaintext, encryptionContext);

        // 5. Trả về Base64
        return Base64.getEncoder().encodeToString(result.getResult());
    }

    /**
     * Giải mã envelope message do encrypt() tạo ra.
     *
     * @param keyArn            KMS Key ARN (bắt buộc dùng key ARN khi decrypt)
     * @param region            AWS Region
     * @param base64Ciphertext  chuỗi Base64 từ encrypt()
     * @param encryptionContext phải khớp chính xác với lúc encrypt
     * @return plaintext gốc
     */
    public static byte[] decrypt(String keyArn,
                                 String region,
                                 String base64Ciphertext,
                                 Map<String, String> encryptionContext) {
        byte[] encryptedMessage = Base64.getDecoder().decode(base64Ciphertext);

        KmsClient kmsClient = KmsClient.builder()
                .region(Region.of(region))
                .build();

        MaterialProviders materialProviders = MaterialProviders.builder()
                .MaterialProvidersConfig(MaterialProvidersConfig.builder().build())
                .build();

        IKeyring kmsKeyring = materialProviders.CreateAwsKmsKeyring(
                CreateAwsKmsKeyringInput.builder()
                        .kmsClient(kmsClient)
                        .kmsKeyId(keyArn)
                        .build()
        );

        AwsCrypto awsCrypto = AwsCrypto.builder()
                .withCommitmentPolicy(CommitmentPolicy.RequireEncryptRequireDecrypt)
                .build();

        CryptoResult<byte[], ?> result = awsCrypto.decryptData(
                kmsKeyring,
                encryptedMessage,
                encryptionContext  // SDK verify encryptionContext tự động, throw nếu không khớp
        );

        return result.getResult();
    }

}