package org.claystoneprojects.epochTime.dtos.requests;


import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class SendandDecryptRequest {

@NotBlank
private String deviceId;

private String platform;

@NotBlank
private String path;

@NotBlank
private String sessionSecretBase64;

@NotBlank
private String plaintextJson;

private Long timestampOverrideSec;
private String aadOverride;
private String traceId;

public BuildEnvelopeRequest toBuildEnvelopeRequest() {
    return BuildEnvelopeRequest.builder()
            .deviceId(this.deviceId)
            .platform(this.platform)
            .path(this.path)
            .sessionSecretBase64(this.sessionSecretBase64)
            .plaintextJson(this.plaintextJson)
            .timestampOverrideSec(this.timestampOverrideSec)
            .aadOverride(this.aadOverride)
            .traceId(this.traceId)
            .build();
}
}