package org.claystoneprojects.epochTime.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import static org.claystoneprojects.epochTime.utilities.EpochTimeUtilities.*;

@Component
public class EpochAESGCMCryptoHelperImpl implements EpochAESGCMCryptoHelper {

    private static final Logger log = LoggerFactory.getLogger(EpochAESGCMCryptoHelperImpl.class);

    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    public SecretKey deriveEpochAesKey(
            byte[] deviceSessionSecret,
            long epochWindow,
            String deviceId,
            String direction,
            byte[] salt) {
        if (deviceSessionSecret == null || deviceSessionSecret.length == 0) {
            log.warn("HKDF key derivation rejected: empty deviceSessionSecret (deviceId={}, epochWindow={}, direction={})",
                    deviceId, epochWindow, direction);
            throw new IllegalArgumentException("deviceSessionSecret must not be empty");
        }

        log.debug("Deriving epoch AES-256 key (deviceId={}, epochWindow={}, direction={}, secretLen={})",
                deviceId, epochWindow, direction, deviceSessionSecret.length);

        String infoStr = "annapurna-pay-gw|" + direction + "|" + deviceId + "|" + epochWindow;
        byte[] okm = hkdfSha256(
                salt,
                deviceSessionSecret,
                infoStr.getBytes(StandardCharsets.UTF_8),
                AES_KEY_BYTES,
                deviceId,
                epochWindow,
                direction
        );
        try {
            SecretKey key = new SecretKeySpec(okm, "AES");
            log.trace("Derived epoch AES-256 key successfully (deviceId={}, epochWindow={}, direction={})",
                    deviceId, epochWindow, direction);
            return key;
        } finally {
            Arrays.fill(okm, (byte) 0);
        }
    }

    @Override
    public EncryptedEnvelope encrypt(SecretKey aesKey, byte[] plaintext, byte[] aad) {
        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(CIPHER_ALG);
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }

            byte[] cipherWithTag = cipher.doFinal(plaintext);
            int tagLengthBytes = GCM_TAG_LENGTH_BITS / 8;
            int cipherOnlyLength = cipherWithTag.length - tagLengthBytes;

            byte[] cipherBytes = Arrays.copyOfRange(cipherWithTag, 0, cipherOnlyLength);
            byte[] tagBytes = Arrays.copyOfRange(cipherWithTag, cipherOnlyLength, cipherWithTag.length);

            log.debug("AES-256-GCM encryption succeeded (ivLen={}, plainLen={}, cipherLen={}, tagLen={})",
                    iv.length, plaintext.length, cipherBytes.length, tagBytes.length);

            Base64.Encoder b64 = Base64.getEncoder();
            return new EncryptedEnvelope(
                    b64.encodeToString(iv),
                    b64.encodeToString(cipherBytes),
                    b64.encodeToString(tagBytes)
            );
        } catch (GeneralSecurityException ex) {
            log.error("AES-256-GCM encryption failed (alg={}, plainLen={}, reason={})",
                    CIPHER_ALG, plaintext != null ? plaintext.length : 0, ex.getMessage(), ex);
            throw new IllegalStateException("AES-256-GCM encryption failed", ex);
        }
    }

    @Override
    public byte[] decrypt(SecretKey aesKey, org.claystoneprojects.epochTime.service.EpochAESGCMCryptoHelper.EncryptedEnvelope envelope, byte[] aad) {
        try {
            Base64.Decoder b64 = Base64.getDecoder();
            byte[] iv = b64.decode(envelope.iv());
            byte[] cipherBytes = b64.decode(envelope.ciphertext());
            byte[] tagBytes = b64.decode(envelope.tag());

            if (iv.length != GCM_IV_LENGTH) {
                log.warn("Invalid GCM IV length during decryption (expected={}, actual={})",
                        GCM_IV_LENGTH, iv.length);
                throw new IllegalArgumentException("Invalid GCM IV length");
            }

            byte[] cipherWithTag = ByteBuffer.allocate(cipherBytes.length + tagBytes.length)
                    .put(cipherBytes)
                    .put(tagBytes)
                    .array();

            Cipher cipher = Cipher.getInstance(CIPHER_ALG);
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }

            byte[] plain = cipher.doFinal(cipherWithTag);
            log.debug("AES-256-GCM decryption succeeded (ivLen={}, cipherLen={}, plainLen={})",
                    iv.length, cipherBytes.length, plain.length);
            return plain;
        } catch (IllegalArgumentException ex) {
            log.warn("AES-256-GCM input/Base64/IV validation failed (reason={})", ex.getMessage());
            throw ex;
        } catch (GeneralSecurityException ex) {
            log.warn("AES-256-GCM decryption or GCM tag verification failed (alg={}, reason={})",
                    CIPHER_ALG, ex.getMessage());
            throw new IllegalArgumentException("AES-256-GCM decryption or tag verification failed", ex);
        }
    }

    /**
     * RFC 5869 Extract-and-Expand using HMAC-SHA256.
     */
    private byte[] hkdfSha256(
            byte[] salt,
            byte[] ikm,
            byte[] info,
            int length,
            String deviceId,
            long epochWindow,
            String direction) {
        try {
            Mac extractMac = Mac.getInstance(HMAC_ALG);
            byte[] effectiveSalt = (salt == null || salt.length == 0)
                    ? new byte[extractMac.getMacLength()]
                    : salt;
            extractMac.init(new SecretKeySpec(effectiveSalt, HMAC_ALG));
            byte[] prk = extractMac.doFinal(ikm);

            Mac expandMac = Mac.getInstance(HMAC_ALG);
            expandMac.init(new SecretKeySpec(prk, HMAC_ALG));

            int hashLen = expandMac.getMacLength();
            int n = (int) Math.ceil((double) length / hashLen);
            if (n > 255) {
                log.error("HKDF output length exceeded RFC 5869 limit (requestedBytes={}, hashLen={}, n={}, deviceId={}, epochWindow={}, direction={})",
                        length, hashLen, n, deviceId, epochWindow, direction);
                throw new IllegalArgumentException("HKDF output length too large");
            }

            byte[] okm = new byte[n * hashLen];
            byte[] previousT = new byte[0];

            for (int i = 1; i <= n; i++) {
                expandMac.reset();
                expandMac.update(previousT);
                if (info != null && info.length > 0) {
                    expandMac.update(info);
                }
                expandMac.update((byte) i);
                previousT = expandMac.doFinal();
                System.arraycopy(previousT, 0, okm, (i - 1) * hashLen, hashLen);
            }

            Arrays.fill(prk, (byte) 0);
            return Arrays.copyOf(okm, length);
        } catch (GeneralSecurityException ex) {
            log.error("HKDF-SHA256 derivation failed (deviceId={}, epochWindow={}, direction={}, reason={})",
                    deviceId, epochWindow, direction, ex.getMessage(), ex);
            throw new IllegalStateException("HKDF-SHA256 derivation failed", ex);
        }
    }
}