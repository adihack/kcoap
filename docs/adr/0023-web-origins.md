# 0023. A WebSocket listener accepts pages of its own origin, and others only by name

Date: 2026-12-25. Status: accepted. Finding 2 of the security review before 0.2.0.

## Context

Any web page may open a WebSocket to any host and port that its visitor's browser reaches. The same-origin policy does
not cover WebSockets: the browser names the page in the `Origin` header and leaves the decision to the server, which
"SHOULD" check it if it is not meant for every page (RFC 6455 §10.2). `KtorWebSocketListener` did not look at the header.
So a page on the Internet could read and write the resources of a CoAP server that relied on being bound to 127.0.0.1 or
on standing in a home network, as long as they were public: the review sent the bytes that a browser sends, and the
handler of a `PUT /door` ran.

What makes this harder than comparing two strings:

- **The listener does not know its own origin.** `Host` has the name and the port that the browser used, but no scheme,
  and behind a proxy that ends TLS the page is `https` while the listener sees `http`.
- **DNS rebinding.** A page of `http://evil.example:8080` can change where its name leads, to 127.0.0.1 or to a gateway
  at 192.168.1.5, and then opens a WebSocket to `evil.example:8080`. `Origin` and `Host` agree, and the handshake is
  that of a page of the server's own.

## Decision

A handshake is answered with 403 before the upgrade, unless one of these holds:

1. **It has no `Origin`.** RFC 6455 §4.1 obliges browsers to send one, so this is another client. It could write there
   what it likes, so refusing it would protect nothing.
2. **Its origin is in `allowedOrigins`,** a list that is empty by default.
3. **Its origin is the server's own:** the host and the port of `Host`, where a `Host` without a port has the default port
   of the page's scheme; and
   - the page is `https`. A browser lets such a page open only a `wss` WebSocket to a name, and then checks that the server
     has a certificate for it, which a server that `evil.example` was rebound to has not. It does not matter whether the
     listener's engine or a proxy in front of it ends the TLS; or
   - the page is `http`, the listener is not a `coaps+ws` one, and the host is an IP address or `localhost`. No DNS answer
     decides where these lead.

Refused with the rest: `Origin: null`, which any page can send from a sandboxed frame; more than one `Origin`, or
anything in it that is not one origin; the same host with another port, which may be anybody's server; and **a page over
`http` under a name, even the server's own**, such as `http://gateway.local`. The last is the price of holding against DNS
rebinding, and the application pays it once, with an entry in the list.

The rule is the same whatever address the listener is bound to. A rule for loopback alone would leave out the home network,
which is where devices are, and an application's own ktor server does not tell the listener what it is bound to.

`allowedOrigins` is a list of exact origins, on the constructor and on `start`. The check itself is in
`coapOverWebSockets`, so it is there however the listener is served. An entry that is not an origin (`*`, `null`, a
trailing slash, a missing scheme, a `ws` URI) throws where it is written, since it would never match, or would mean every
page.

The first refusal of a listener is a WARN line, which names the origin to list, and further ones are DEBUG lines. A
developer whose page is refused sees why without changing the log level, and a page that tries for ever costs one line.
Nothing from the headers gets into the log but an origin that was parsed.

## Alternatives considered

- **The host rule alone,** without the condition on names. It is what most servers do, and DNS rebinding defeats it.
- **To list every page,** with no rule for the server's own. It is simpler, but the address under which a server is reached
  is often not known when it starts (a free port, DHCP, a container's port mapping), and that is the case of an application
  that serves its page itself. What applications do then is to switch the check off.
- **A predicate,** or a wildcard for subdomains. A predicate gets the header's text, and the usual mistakes (`endsWith`,
  `contains`, a `true` left over from development) open the server without a sign. A list covers a page on a known site,
  a development server and an app in a web view. What it cannot express are pages that are not known beforehand, such as
  those of a public server that every page may use. A parameter for them can be added when somebody needs it, without
  breaking the list.
- **`request.origin` of ktor,** which follows `X-Forwarded-Host` where the application installs ktor's plugin for it.
  `Host` alone is easier to reason about; behind a proxy that replaces it, the page is listed.
- **To leave it to the application,** with ktor's CORS plugin or an interceptor. `start` has no place for one, and the
  default would stay open.

## Consequences

- A page from another origin needs an entry, also in development, where the page's own server has another port.
- Some WebSocket libraries outside browsers write an `Origin` made from the server's URL. They pass for a page of the
  server's own, so over `ws` under a name they need an entry too.
- The check is about browsers. It does not say who a client is: another program connects without an `Origin`. Resources that
  not everybody may use need message security (OSCORE, EDHOC) and an access policy (ADR 0008), on loopback too.
- What remains: a browser that lets an `https` page open a `ws` WebSocket to a name, such as a web view whose app turned
  mixed content on, takes the certificate out of rule 3. And a page of `http://192.168.1.5` that stays open while its
  computer moves to another network is the own page of whatever has that address there.
- The other listeners need no such check, since a page cannot make a browser speak CoAP to them. Over TCP the first
  message must be a CSM (RFC 8323 §5.3), whose code is 0xE1 in the second byte. In an HTTP request there is a letter, in a
  TLS ClientHello a 3 and in WebRTC's STUN requests to a TURN server a 3 too, so the server ends the connection
  (`EndpointOverRealSocketsTest.rfc8323Section5_3AServerDoesNothingForWhatABrowserCanSend`); inside TLS it is the same.
  Over UDP, WebRTC can send a STUN request to any port; it begins with two zero bits, which is not CoAP's version 1, so
  it is ignored (RFC 7252 §3).
