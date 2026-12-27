package ua.obs.esign.web;

import org.springframework.web.bind.annotation.*;
import ua.obs.esign.application.PendingSignatureQueries;
import ua.obs.esign.domain.*;
import ua.obs.esign.integration.security.CurrentUser;

@RestController
@RequestMapping("/api/v1/esign")
public class PendingSignatureController {
    private final PendingSignatureQueries queries;
    public PendingSignatureController(PendingSignatureQueries queries) { this.queries=queries; }
    @GetMapping("/pending") public PendingSignatures pending(@CurrentUser SigningActor actor) { return queries.pending(actor); }
}
