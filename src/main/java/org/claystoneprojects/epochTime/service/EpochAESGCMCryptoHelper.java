package org.claystoneprojects.epochTime.service;

import javax.crypto.SecretKey;

public interface EpochAESGCMCryptoHelper {

    record EncryptedEnvelope(String iv, String ciphertext, String tag) {}

    SecretKey deriveEpochAesKey(
            byte[] deviceSessionSecret,
            long epochWindow,
            String deviceId,
            String direction,
            byte[] salt);

    EncryptedEnvelope encrypt(SecretKey aesKey, byte[] plaintext, byte[] aad);

    byte[] decrypt(SecretKey aesKey, EncryptedEnvelope envelope, byte[] aad);
}