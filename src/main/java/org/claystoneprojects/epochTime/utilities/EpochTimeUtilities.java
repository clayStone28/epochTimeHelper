package org.claystoneprojects.epochTime.utilities;

import java.nio.charset.StandardCharsets;

public class EpochTimeUtilities {

    //GATEWAYCRYPTOENVELOPEFILTER
    public static final long EPOCH_WINDOW_SECONDS = 30L;
    public static final long MAX_SKEW_SECONDS = 30L;
    public static final long REPLAY_TTL_SECONDS = 60L;
    public static final byte[] HKDF_SALT = "annapurna-pay-gw-hkdf-v1".getBytes(StandardCharsets.UTF_8);

    //AESGCMCRYPTOHELPER
    public static final String HMAC_ALG = "HmacSHA256";
    public static final String CIPHER_ALG = "AES/GCM/NoPadding";
    public static final int GCM_IV_LENGTH = 12;      // 96-bit IV recommended for GCM
    public static final int GCM_TAG_LENGTH_BITS = 128; // 16-byte authentication tag
    public static final int AES_KEY_BYTES = 32;      // AES-256
}
