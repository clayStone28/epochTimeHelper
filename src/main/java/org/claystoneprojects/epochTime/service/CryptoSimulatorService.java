package org.claystoneprojects.epochTime.service;

import tools.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.SecretKey;

import org.claystoneprojects.epochTime.dtos.requests.BuildEnvelopeRequest;
import org.claystoneprojects.epochTime.dtos.requests.SendandDecryptRequest;
import org.claystoneprojects.epochTime.dtos.responses.BuiltEnvelopeResponse;
import org.claystoneprojects.epochTime.dtos.responses.DispatchResultResponse;
import org.claystoneprojects.epochTime.service.EpochAESGCMCryptoHelper.EncryptedEnvelope;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;


@Service
public class CryptoSimulatorService {

    private static final Logger log = LoggerFactory.getLogger(CryptoSimulatorService.class);

    private final EpochAESGCMCryptoHelper cryptoHelper;
    private final ObjectMapper objectMapper;
    private final RestClient gatewayClient;
    private final byte[] hkdfSalt;
    private final long epochSeconds;

    public CryptoSimulatorService(
            EpochAESGCMCryptoHelper cryptoHelper,
            ObjectMapper objectMapper,
            @Value("${gateway.target.base-url}") String targetBaseUrl,
            @Value("${gateway.crypto.hkdf-salt}") String hkdfSaltStr,
            @Value("${gateway.crypto.epoch-seconds:30}") long epochSeconds) {
        this.cryptoHelper = cryptoHelper;
        this.objectMapper = objectMapper;
        this.gatewayClient = RestClient.builder()
                .baseUrl(targetBaseUrl)
                .build();
        this.hkdfSalt = hkdfSaltStr.getBytes(StandardCharsets.UTF_8);
        this.epochSeconds = epochSeconds;
    }

    public BuiltEnvelopeResponse buildEnvelope(BuildEnvelopeRequest req) {
        long ts = req.getTimestampOverrideSec() != null
                ? req.getTimestampOverrideSec()
                : Instant.now().getEpochSecond();
        long epochWindow = Math.floorDiv(ts, epochSeconds);
        String aadStr = (req.getAadOverride() != null && !req.getAadOverride().isBlank())
                ? req.getAadOverride()
                : req.getDeviceId() + "|" + epochWindow + "|" + req.getPath();

        byte[] secretBytes = Base64.getDecoder().decode(req.getSessionSecretBase64().trim());
        SecretKey reqKey = cryptoHelper.deriveEpochAesKey(
                secretBytes,
                epochWindow,
                req.getDeviceId(),
                "REQ",
                hkdfSalt
        );

        EncryptedEnvelope envelope = cryptoHelper.encrypt(
                reqKey,
                req.getPlaintextJson().getBytes(StandardCharsets.UTF_8),
                aadStr.getBytes(StandardCharsets.UTF_8)
        );

        String platform = (req.getPlatform() != null && !req.getPlatform().isBlank())
                ? req.getPlatform()
                : "ANDROID";
        String traceId = (req.getTraceId() != null && !req.getTraceId().isBlank())
                ? req.getTraceId()
                : "sim-" + Instant.now().toEpochMilli();

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("X-Platform", platform);
        headers.put("X-Device-Id", req.getDeviceId());
        headers.put("X-Timestamp", String.valueOf(ts));
        headers.put("X-Trace-Id", traceId);

        log.debug("Built REQ envelope (deviceId={}, path={}, ts={}, epochWindow={})",
                req.getDeviceId(), req.getPath(), ts, epochWindow);

        return BuiltEnvelopeResponse.builder()
                .timestampSec(ts)
                .epochWindow(epochWindow)
                .aad(aadStr)
                .headers(headers)
                .envelope(envelope)
                .build();
    }

    public DispatchResultResponse sendAndDecrypt(SendandDecryptRequest req) {
        BuiltEnvelopeResponse built = buildEnvelope(req.toBuildEnvelopeRequest());

        String rawBody;
        int statusCode;
        try {
            ResponseEntity<String> gwResponse = gatewayClient.post()
                    .uri(req.getPath())
                    .contentType(MediaType.APPLICATION_JSON)
                    .headers(h -> built.getHeaders().forEach(h::add))
                    .body(built.getEnvelope())
                    .retrieve()
                    .toEntity(String.class);

            statusCode = gwResponse.getStatusCode().value();
            rawBody = gwResponse.getBody();
        } catch (RestClientResponseException ex) {
            statusCode = ex.getStatusCode().value();
            rawBody = ex.getResponseBodyAsString();
            log.warn("Gateway returned non-2xx status (status={}, path={}, deviceId={})",
                    statusCode, req.getPath(), req.getDeviceId());
            return DispatchResultResponse.builder()
                    .gatewayHttpStatus(statusCode)
                    .timestampSec(built.getTimestampSec())
                    .epochWindow(built.getEpochWindow())
                    .rawResponseBody(rawBody)
                    .decryptedResponseJson(null)
                    .build();
        }

        String decryptedJson = tryDecryptResponse(
                req.getSessionSecretBase64(),
                built.getTimestampSec(),
                req.getDeviceId(),
                req.getPath(),
                rawBody
        );

        return DispatchResultResponse.builder()
                .gatewayHttpStatus(statusCode)
                .timestampSec(built.getTimestampSec())
                .epochWindow(built.getEpochWindow())
                .rawResponseBody(rawBody)
                .decryptedResponseJson(decryptedJson)
                .build();
    }

    private String tryDecryptResponse(
            String sessionSecretBase64,
            long ts,
            String deviceId,
            String path,
            String rawResponseBody) {
        if (rawResponseBody == null || rawResponseBody.isBlank()) {
            return null;
        }
        try {
            EncryptedEnvelope resEnvelope = objectMapper.readValue(rawResponseBody, EncryptedEnvelope.class);
            if (resEnvelope.iv() == null || resEnvelope.ciphertext() == null || resEnvelope.tag() == null) {
                return null;
            }
            long epochWindow = Math.floorDiv(ts, epochSeconds);
            String aadStr = deviceId + "|" + epochWindow + "|" + path;
            byte[] secretBytes = Base64.getDecoder().decode(sessionSecretBase64.trim());

            SecretKey resKey = cryptoHelper.deriveEpochAesKey(
                    secretBytes,
                    epochWindow,
                    deviceId,
                    "RES",
                    hkdfSalt
            );
            byte[] plainBytes = cryptoHelper.decrypt(
                    resKey,
                    resEnvelope,
                    aadStr.getBytes(StandardCharsets.UTF_8)
            );
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (Exception ex) {
            log.debug("Could not decrypt response as RES envelope (deviceId={}, path={}, reason={})",
                    deviceId, path, ex.getMessage());
            return null;
        }
    }

}
