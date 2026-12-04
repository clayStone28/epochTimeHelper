package org.claystoneprojects.epochTime.dtos.responses;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.claystoneprojects.epochTime.service.EpochAESGCMCryptoHelper;

import java.util.Map;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class BuiltEnvelopeResponse {

    private long timestampSec;
    private long epochWindow;
    private String aad;
    private Map<String, String> headers;
    private EpochAESGCMCryptoHelper.EncryptedEnvelope envelope;
}