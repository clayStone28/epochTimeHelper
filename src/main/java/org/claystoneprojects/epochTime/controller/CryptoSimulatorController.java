package org.claystoneprojects.epochTime.controller;

import jakarta.validation.Valid;
import org.claystoneprojects.epochTime.dtos.requests.BuildEnvelopeRequest;
import org.claystoneprojects.epochTime.dtos.requests.SendandDecryptRequest;
import org.claystoneprojects.epochTime.dtos.responses.BuiltEnvelopeResponse;
import org.claystoneprojects.epochTime.dtos.responses.DispatchResultResponse;
import org.claystoneprojects.epochTime.service.CryptoSimulatorService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/test/envelope")
public class CryptoSimulatorController {

    private final CryptoSimulatorService simulatorService;

    public CryptoSimulatorController(CryptoSimulatorService simulatorService) {
        this.simulatorService = simulatorService;
    }

    @PostMapping("/build")
    public ResponseEntity<BuiltEnvelopeResponse> buildEnvelope(@Valid @RequestBody BuildEnvelopeRequest req) {
        return ResponseEntity.ok(simulatorService.buildEnvelope(req));
    }

    @PostMapping("/send-and-decrypt")
    public ResponseEntity<DispatchResultResponse> sendAndDecrypt(@Valid @RequestBody SendandDecryptRequest req) {
        DispatchResultResponse result = simulatorService.sendAndDecrypt(req);
        return ResponseEntity.status(result.getGatewayHttpStatus()).body(result);
    }
}