package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.transport.Endpoint
import kotlin.test.assertIs

/**
 * The response [response] verified to ([ProtectedRequest.unprotectResponse]), failing the test when it was handed
 * on unverified.
 */
internal suspend fun ProtectedRequest.verified(response: CoapMessage): CoapMessage =
    assertIs<ResponseVerification.Verified>(unprotectResponse(response), "verified").message

/** [ClientMessageSecurity.protectRequest] for a test without a link: 1152 bytes, what RFC 7252 §4.6 assumes of one. */
internal suspend fun ClientMessageSecurity.protectRequest(request: CoapMessage, peer: Endpoint): ProtectedRequest? =
    protectRequest(request, peer, maxMessageSize = 1152)
