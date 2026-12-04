package org.claystoneprojects.epochTime.dtos.responses;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class DispatchResultResponse {

    private int gatewayHttpStatus;
    private long timestampSec;
    private long epochWindow;
    private String rawResponseBody;
    private String decryptedResponseJson;
}