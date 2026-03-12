package com.example.demo.service.v1;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.*;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

public class KmsCryptoService {

    private final KmsClient kmsClient = KmsClient.builder().region(Region.AP_SOUTHEAST_1).build();

    private static final int IV_LENGTH = 12;
    private static final int TAG_LENGTH = 128;

    public String encrypt(String text, String keyArn) throws Exception {

        GenerateDataKeyResponse dataKey = kmsClient.generateDataKey(
                GenerateDataKeyRequest.builder()
                        .keyId(keyArn)
                        .keySpec(DataKeySpec.AES_256)
                        .build());

        byte[] plainKey = dataKey.plaintext().asByteArray();
        byte[] encryptedKey = dataKey.ciphertextBlob().asByteArray();

        byte[] iv = new byte[IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(plainKey, "AES"),
                new GCMParameterSpec(TAG_LENGTH, iv)
        );

        byte[] cipherText = cipher.doFinal(text.getBytes());

        String result = Base64.getEncoder().encodeToString(encryptedKey)
                + ":"
                + Base64.getEncoder().encodeToString(iv)
                + ":"
                + Base64.getEncoder().encodeToString(cipherText);

        return result;
    }

    public String decrypt(String payload) throws Exception {

        String[] parts = payload.split(":");

        byte[] encryptedKey = Base64.getDecoder().decode(parts[0]);
        byte[] iv = Base64.getDecoder().decode(parts[1]);
        byte[] cipherText = Base64.getDecoder().decode(parts[2]);

        DecryptResponse decryptKey = kmsClient.decrypt(
                DecryptRequest.builder()
                        .ciphertextBlob(SdkBytes.fromByteArray(encryptedKey))
                        .build());

        byte[] plainKey = decryptKey.plaintext().asByteArray();

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        cipher.init(
                Cipher.DECRYPT_MODE,
                new SecretKeySpec(plainKey, "AES"),
                new GCMParameterSpec(TAG_LENGTH, iv)
        );

        byte[] plainText = cipher.doFinal(cipherText);

        return new String(plainText);
    }
}