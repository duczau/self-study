package com.example.demo.service.awssdkv2;

import com.amazonaws.encryptionsdk.AwsCrypto;
import com.amazonaws.encryptionsdk.CommitmentPolicy;
import com.amazonaws.encryptionsdk.CryptoAlgorithm;
import com.amazonaws.encryptionsdk.CryptoResult;
import com.amazonaws.encryptionsdk.caching.CachingCryptoMaterialsManager;
import com.amazonaws.encryptionsdk.caching.LocalCryptoMaterialsCache;
import com.amazonaws.encryptionsdk.kmssdkv2.KmsMasterKeyProvider;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.auth.StsAssumeRoleCredentialsProvider;
import software.amazon.awssdk.services.sts.model.AssumeRoleRequest;
import software.amazon.cryptography.materialproviders.IKeyring;
import software.amazon.cryptography.materialproviders.MaterialProviders;
import software.amazon.cryptography.materialproviders.model.CreateAwsKmsKeyringInput;
import software.amazon.cryptography.materialproviders.model.MaterialProvidersConfig;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

public class Test {
    // ── Cache config ──────────────────────────────────────────────
    private static final int CACHE_CAPACITY = 100;
    private static final long MAX_AGE_MS = TimeUnit.MINUTES.toMillis(5); // data key sống tối đa 5 phút
    private static final long MAX_MESSAGES = 10000L; // tối đa 1000 message / data key
    private static final long MAX_BYTES = 256L * 1024 * 1024; // tối đa 256 MB / data key

    // ── CachingCMM — khởi tạo lazy, giữ nguyên suốt vòng đời app ──
    private static volatile CachingCryptoMaterialsManager cachingCmm;
    private static volatile AwsCrypto awsCryptoCached;

    // runs on an independent thread
    private static final int CORE_THREADS = Runtime.getRuntime().availableProcessors();
    private static final int QUEUE_SIZE = 50000; // số lượng task chạy decrypt
    private static ExecutorService executor;

    // --- Demo ---
    public static void main(String[] args) throws Exception {
        String keyArn = "";
        String region = "ap-southeast-1";
        String assumeRole = "ap-southeast-1";
        Map<String, String> ctx = Collections.singletonMap("purpose", "user-data-encryption");
        Map<String, String> ctx2 = Collections.singletonMap("purpose2", "user-data-encryption2");

        // String encrypted = encrypt(keyArn, region, "Hello,
        // World!".getBytes(StandardCharsets.UTF_8), ctx);
        // System.out.println("Encrypted (Base64): " + encrypted);
        //
        // byte[] decrypted = decrypt(keyArn, region, encrypted, ctx);
        // System.out.println("Decrypted: " + new String(decrypted,
        // StandardCharsets.UTF_8));
        //
        // AwsEsdkHeaderParser.printHeader(AwsEsdkHeaderParser.parseHeader(encrypted));
        // System.out.println("Header: " + new String(decrypted,
        // StandardCharsets.UTF_8));

        // for (int i = 0; i < 100; i++) {
        // String encText = encryptWithCache(keyArn, region, null,
        // new String("text so " + i).getBytes(StandardCharsets.UTF_8), ctx);
        // System.out.println(i + " ==" + encText);
        // }

        InstrumentedCachingCMM instrumentedCmm = new InstrumentedCachingCMM(
                getCachingCmm(keyArn, region, null));

        // for (String cpt : Data.cipherTexts) {
        // byte[] decText = decryptWithCache(keyArn, region, null,
        // cpt, ctx, instrumentedCmm);
        // System.out.println(" ==" + new String(decText, StandardCharsets.UTF_8));
        // }
        // instrumentedCmm.printStats();
        System.out.println(Runtime.getRuntime().availableProcessors());

        // run with executor
        ThreadFactory threadFactory = new ThreadFactory() {
            private final AtomicInteger count = new AtomicInteger(0);

            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "decrypt-worker-" + count.incrementAndGet());
                t.setDaemon(true); // không block JVM shutdown
                return t;
            }
        };
        runWithExecutor(threadFactory);

        decryptAll(keyArn, region, null, ctx, instrumentedCmm, Data.cipherTexts, 30, TimeUnit.SECONDS);
        shutdown();
    }

    private static void runWithExecutor(ThreadFactory threadFactory) {
        executor = new ThreadPoolExecutor(
                1,
                1,
                0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<Runnable>(QUEUE_SIZE),
                threadFactory,
                new ThreadPoolExecutor.CallerRunsPolicy() // backpressure nếu queue đầy
        );
    }

    public static List<String> decryptAll(String keyArn, String region, String assumeRole, Map<String, String> ctx,
            InstrumentedCachingCMM instrumentedCmm, List<String> ciphertexts,
            long timeout, TimeUnit unit) throws Exception {
        final long deadlineNs = System.nanoTime() + unit.toNanos(timeout);

        System.out.printf("[MAIN] decryptAll called on thread: %s%n",
                Thread.currentThread().getName());

        final List<Future<byte[]>> futures = new ArrayList<>(ciphertexts.size());
        for (String ct : ciphertexts) {
            futures.add(executor.submit(new Callable<byte[]>() {
                @Override
                public byte[] call() {
                    return decryptWithCache(keyArn, region, assumeRole, ct, ctx, instrumentedCmm);
                }
            }));
        }

        final List<String> results = new ArrayList<>(futures.size());
        try {
            for (Future<byte[]> f : futures) {
                long remainNs = deadlineNs - System.nanoTime();
                if (remainNs <= 0)
                    throw new TimeoutException("Decrypt timeout");
                results.add(new String(f.get(remainNs, TimeUnit.NANOSECONDS), StandardCharsets.UTF_8));
            }
        } catch (Exception e) {
            for (Future<byte[]> f : futures) {
                f.cancel(true);
            }
            throw e;
        }

        System.out.printf("[MAIN] decryptAll done on thread: %s%n",
                Thread.currentThread().getName());
        return results;
    }

    public static void shutdown() throws InterruptedException {
        executor.shutdown();
        if (!executor.awaitTermination(30, TimeUnit.SECONDS)) {
            executor.shutdownNow();
        }
    }

    /**
     * Mã hóa AES-256-GCM với envelope encryption sử dụng AWS Encryption SDK v3.
     * <p>
     * SDK tự động xử lý:
     * - Sinh DEK (Data Encryption Key) ngẫu nhiên
     * - Mã hóa DEK bằng KMS CMK (envelope)
     * - AES-256-GCM + HKDF key derivation + key commitment
     * - Đóng gói header + encryptedDEK + ciphertext thành 1 message
     *
     * @param keyArn            KMS Key ARN
     * @param region            AWS Region (vd: "ap-southeast-1")
     * @param plaintext         dữ liệu cần mã hóa
     * @param encryptionContext metadata gắn kèm (AAD), không bí mật nhưng bắt buộc
     *                          khi decrypt
     * @return Base64-encoded encrypted message (header + encrypted DEK +
     *         ciphertext)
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
                        .build());

        // 3. Khởi tạo AWS Encryption SDK
        // ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY: AES-256-GCM + HKDF + key commitment
        // (không có ECDSA signing)
        // Dùng bản không signing để decrypt nhanh hơn khi cả encrypt/decrypt đều trong
        // cùng trust boundary
        AwsCrypto awsCrypto = AwsCrypto.builder()
                .withCommitmentPolicy(CommitmentPolicy.RequireEncryptRequireDecrypt)
                .withEncryptionAlgorithm(CryptoAlgorithm.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY)
                .build();

        // 4. Mã hóa — SDK tự sinh DEK, wrap bằng KMS, đóng gói toàn bộ vào 1 encrypted
        // message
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
                        .build());

        AwsCrypto awsCrypto = AwsCrypto.builder()
                .withCommitmentPolicy(CommitmentPolicy.RequireEncryptRequireDecrypt)
                .build();

        CryptoResult<byte[], ?> result = awsCrypto.decryptData(
                kmsKeyring,
                encryptedMessage,
                encryptionContext // SDK verify encryptionContext tự động, throw nếu không khớp
        );

        return result.getResult();
    }

    public static String encryptWithCache(String keyArn,
            String region,
            String assumeRoleArn,
            byte[] plaintext,
            Map<String, String> encryptionContext) {
        CachingCryptoMaterialsManager cmm = getCachingCmm(keyArn, region, assumeRoleArn);

        CryptoResult<byte[], ?> result = getAwsCryptoCached().encryptData(cmm, plaintext, encryptionContext);

        return Base64.getEncoder().encodeToString(result.getResult());
    }

    public static byte[] decryptWithCache(String keyArn,
            String region,
            String assumeRoleArn,
            String base64Ciphertext,
            Map<String, String> encryptionContext,
            InstrumentedCachingCMM instrumentedCmm) {
        byte[] encryptedMessage = Base64.getDecoder().decode(base64Ciphertext);

        // CachingCryptoMaterialsManager cmm = getCachingCmm(keyArn, region,
        // assumeRoleArn);

        CryptoResult<byte[], ?> result = getAwsCryptoCached().decryptData(instrumentedCmm, encryptedMessage);

        // Verify encryptionContext thủ công — CMM legacy không tự verify khi decrypt
        verifyEncryptionContext(result.getEncryptionContext(), encryptionContext);

        return result.getResult();
    }

    /**
     * Double-checked locking — khởi tạo CachingCMM 1 lần duy nhất, thread-safe.
     * Nếu app cần nhiều keyArn khác nhau, đổi thành Map<String, CachingCMM>.
     */
    private static CachingCryptoMaterialsManager getCachingCmm(String keyArn,
            String region,
            String assumeRoleArn) {
        if (cachingCmm == null) {
            synchronized (Test.class) {
                if (cachingCmm == null) {
                    KmsClient kmsClient = buildKmsClient(region, assumeRoleArn);

                    KmsMasterKeyProvider masterKeyProvider = KmsMasterKeyProvider.builder()
                            .customRegionalClientSupplier(r -> kmsClient)
                            .buildStrict(keyArn); // strict: chỉ chấp nhận đúng keyArn này

                    cachingCmm = CachingCryptoMaterialsManager.newBuilder()
                            .withMasterKeyProvider(masterKeyProvider)
                            .withCache(new LocalCryptoMaterialsCache(CACHE_CAPACITY))
                            .withMaxAge(MAX_AGE_MS, TimeUnit.MILLISECONDS)
                            .withMessageUseLimit(MAX_MESSAGES)
                            .withByteUseLimit(MAX_BYTES)
                            .build();
                }
            }
        }
        return cachingCmm;
    }

    private static AwsCrypto getAwsCryptoCached() {
        if (awsCryptoCached == null) {
            synchronized (Test.class) {
                if (awsCryptoCached == null) {
                    awsCryptoCached = AwsCrypto.builder()
                            .withCommitmentPolicy(
                                    CommitmentPolicy.RequireEncryptRequireDecrypt)
                            .build();
                }
            }
        }
        return awsCryptoCached;
    }

    /**
     * Tạo KMS client với credentials phù hợp.
     * Nếu assumeRoleArn != null → dùng StsAssumeRoleCredentialsProvider (tự refresh
     * khi hết hạn).
     * Nếu null → dùng DefaultCredentialsProvider (EC2 instance profile / env vars /
     * ~/.aws).
     */
    private static KmsClient buildKmsClient(String region, String assumeRoleArn) {
        if (assumeRoleArn == null || assumeRoleArn.trim().isEmpty()) {
            return KmsClient.builder()
                    .region(Region.of(region))
                    .credentialsProvider(DefaultCredentialsProvider.create())
                    .build();
        }

        StsClient stsClient = StsClient.builder()
                .region(Region.of(region))
                .credentialsProvider(DefaultCredentialsProvider.create())
                .build();

        StsAssumeRoleCredentialsProvider roleCredentials = StsAssumeRoleCredentialsProvider.builder()
                .stsClient(stsClient)
                .refreshRequest(AssumeRoleRequest.builder()
                        .roleArn(assumeRoleArn)
                        .roleSessionName("kms-cache-session")
                        .durationSeconds(3600) // tự refresh trước khi hết hạn
                        .build())
                .build();

        return KmsClient.builder()
                .region(Region.of(region))
                .credentialsProvider(roleCredentials)
                .build();
    }

    /**
     * Verify encryptionContext: mọi key-value trong expectedContext
     * phải tồn tại và khớp trong actualContext của message.
     */
    private static void verifyEncryptionContext(Map<String, String> actualContext,
            Map<String, String> expectedContext) {
        if (expectedContext == null || expectedContext.isEmpty())
            return;

        for (Map.Entry<String, String> entry : expectedContext.entrySet()) {
            String actualValue = actualContext.get(entry.getKey());
            if (!entry.getValue().equals(actualValue)) {
                throw new SecurityException(
                        "Encryption context mismatch! key='" + entry.getKey() +
                                "' expected='" + entry.getValue() +
                                "' actual='" + actualValue + "'");
            }
        }
    }
}