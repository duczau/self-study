package com.example.demo.service.awssdkv2;

import java.util.concurrent.atomic.AtomicLong;

import com.amazonaws.encryptionsdk.CryptoMaterialsManager;
import com.amazonaws.encryptionsdk.caching.CachingCryptoMaterialsManager;
import com.amazonaws.encryptionsdk.model.DecryptionMaterials;
import com.amazonaws.encryptionsdk.model.DecryptionMaterialsRequest;
import com.amazonaws.encryptionsdk.model.EncryptionMaterials;
import com.amazonaws.encryptionsdk.model.EncryptionMaterialsRequest;

public class InstrumentedCachingCMM implements CryptoMaterialsManager {

    private final CachingCryptoMaterialsManager delegate;
    private final AtomicLong   cacheHits   = new AtomicLong();
    private final AtomicLong   cacheMisses = new AtomicLong();
    private final AtomicLong   totalCalls  = new AtomicLong();

    public InstrumentedCachingCMM(CachingCryptoMaterialsManager delegate) {
        this.delegate = delegate;
    }

    @Override
    public DecryptionMaterials decryptMaterials(DecryptionMaterialsRequest request) {
        long before = System.nanoTime();

        DecryptionMaterials result = delegate.decryptMaterials(request);

        long elapsedMs = (System.nanoTime() - before) / 1_000_000;
        long total     = totalCalls.incrementAndGet();

        // KMS call ~20-80ms, local cache <1ms
        if (elapsedMs < 5) {
            cacheHits.incrementAndGet();
        } else {
            cacheMisses.incrementAndGet();
            System.out.printf("[CACHE MISS] KMS called — elapsed: %dms%n", elapsedMs);
        }

        // Log mỗi 1000 message
        if (total % 1000 == 0) {
            printStats();
        }

        return result;
    }

    @Override
    public EncryptionMaterials getMaterialsForEncrypt(EncryptionMaterialsRequest request) {
        return delegate.getMaterialsForEncrypt(request);
    }

    public void printStats() {
        long hits   = cacheHits.get();
        long misses = cacheMisses.get();
        long total  = hits + misses;
        System.out.printf(
            "[CACHE STATS] total=%,d | hits=%,d | misses=%,d | hit rate=%.1f%%%n",
            total, hits, misses, total == 0 ? 0.0 : 100.0 * hits / total
        );
    }
}