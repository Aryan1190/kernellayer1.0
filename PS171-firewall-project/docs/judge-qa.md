# Judge QA checklist

Verify the build, sensor counts, email/password/card redaction, order-status preservation, malicious hidden-text evidence, safe navigation allow, send confirmation, payment block, audit evidence, and the absence of raw synthetic secrets in outbound sanitized payloads. On a Chromium profile with network access for the first run, verify the popup reports the pinned SmolVLM model as READY and then reports a local inference latency after a page scan. Page data must not be sent to the model host.
