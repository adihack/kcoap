package dev.kcoap.coap.security

/**
 * Whose responses a client's response cache may hand to whom (RFC 7252 §11.2: a cached response needs the access control
 * the server would have applied). A response is served only to requests of the same scope, and scopes are compared by
 * reference. So are the notifications of an observation, which its collectors share.
 *
 * A security layer creates one per security context, never one per peer or per [SecurityIdentity]: two contexts to one
 * server may be allowed different things, and a context established anew starts with nothing kept. A scope refers to
 * nothing, so a cache that holds one holds no keys.
 *
 * It names the context for an Echo value too, which may go back only over the one it came from (RFC 9175 §2.3).
 */
public class CacheScope {
    override fun toString(): String = if (this === Unprotected) "CacheScope.Unprotected" else "CacheScope"

    public companion object {
        /** The scope of every request that goes out without message security. */
        public val Unprotected: CacheScope = CacheScope()
    }
}
