import com.upokecenter.cbor.CBORObject;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.Security;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.Timer;
import java.util.TimerTask;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import net.i2p.crypto.eddsa.EdDSASecurityProvider;
import org.eclipse.californium.core.CoapClient;
import org.eclipse.californium.core.CoapExchange;
import org.eclipse.californium.core.CoapHandler;
import org.eclipse.californium.core.CoapObserveRelation;
import org.eclipse.californium.core.CoapResource;
import org.eclipse.californium.core.CoapResponse;
import org.eclipse.californium.core.CoapServer;
import org.eclipse.californium.core.coap.CoAP;
import org.eclipse.californium.core.coap.MediaTypeRegistry;
import org.eclipse.californium.core.coap.Request;
import org.eclipse.californium.core.config.CoapConfig;
import org.eclipse.californium.core.network.CoapEndpoint;
import org.eclipse.californium.cose.OneKey;
import org.eclipse.californium.edhoc.AppProfile;
import org.eclipse.californium.edhoc.ClientEdhocExecutor;
import org.eclipse.californium.edhoc.Constants;
import org.eclipse.californium.edhoc.EdhocCoapStackFactory;
import org.eclipse.californium.edhoc.EdhocEndpointInfo;
import org.eclipse.californium.edhoc.EdhocResource;
import org.eclipse.californium.edhoc.EdhocSession;
import org.eclipse.californium.edhoc.SharedSecretCalculation;
import org.eclipse.californium.elements.config.Configuration;
import org.eclipse.californium.elements.util.Bytes;
import org.eclipse.californium.oscore.HashMapCtxDB;

/**
 * A Californium server or client with EDHOC and OSCORE for kcoap's interop tests.
 *
 * <pre>
 * Peer server PORT CONFIG          serves on 127.0.0.1:PORT and prints "ready"
 * Peer client BASE CONFIG STEP...  runs EDHOC with BASE, then the steps, one line each
 * </pre>
 *
 * The server's resources take requests under OSCORE only: hello, big (3000 bytes, so block-wise), store (PUT and GET),
 * counter (observable, counting every 0.3 s) and separate (an empty ACK first, the answer 0.4 s later). The client's
 * steps are "GET path", "PUT path text", where text may be @N for N bytes of the alphabet, and "OBSERVE path n". For
 * each the client prints "result CODE HEX[,HEX...]", or "error TEXT".
 *
 * CONFIG is a CBOR map: "method", "suites" (the most preferred first), "combined" (the client sends message_3 with the
 * first step, RFC 9668), "message4", "own" and "peer". An identity has "usage" (0 signature, 1 static Diffie-Hellman),
 * "x", "y" (P-256 only), "curve" (the COSE curve), "cred" (the bytes of CRED_x) and "ids" (its ID_CRED_x; the first is
 * the one an own identity goes by), and "d" for the own private key.
 */
public final class Peer {
	private static final int REPLAY_WINDOW = 32;
	private static final int MAX_UNFRAGMENTED = 4096;
	private static final String EDHOC_PATH = "/.well-known/edhoc";

	private final HashMapCtxDB contexts = new HashMapCtxDB();
	private final HashMap<CBORObject, EdhocSession> sessions = new HashMap<>();
	private final Set<CBORObject> usedConnectionIds = new HashSet<>();
	private final Set<CBORObject> ownIds = new HashSet<>();
	private final CBORObject config;
	private final EdhocEndpointInfo endpoint;

	private Peer(CBORObject config, String edhocUri, String profileKey) {
		this.config = config;
		HashMap<Integer, HashMap<Integer, OneKey>> keyPairs = new HashMap<>();
		HashMap<Integer, HashMap<Integer, CBORObject>> credentials = new HashMap<>();
		HashMap<Integer, HashMap<Integer, CBORObject>> ids = new HashMap<>();
		for (int usage : new int[] { Constants.SIGNATURE_KEY, Constants.ECDH_KEY }) {
			keyPairs.put(usage, new HashMap<>());
			credentials.put(usage, new HashMap<>());
			ids.put(usage, new HashMap<>());
		}
		CBORObject own = config.get("own");
		int usage = own.get("usage").AsInt32();
		int curve = own.get("curve").AsInt32();
		keyPairs.get(usage).put(curve, key(own));
		credentials.get(usage).put(curve, own.get("cred"));
		ids.get(usage).put(curve, own.get("ids").get(0));
		ownIds.add(own.get("ids").get(0));

		HashMap<CBORObject, OneKey> peerKeys = new HashMap<>();
		HashMap<CBORObject, CBORObject> peerCredentials = new HashMap<>();
		CBORObject peer = config.get("peer");
		for (CBORObject id : peer.get("ids").getValues()) {
			peerKeys.put(id, key(peer));
			peerCredentials.put(id, peer.get("cred"));
		}

		List<Integer> suites = new ArrayList<>();
		for (CBORObject suite : config.get("suites").getValues()) suites.add(suite.AsInt32());
		Set<Integer> methods = new HashSet<>();
		methods.add(config.get("method").AsInt32());
		AppProfile profile = new AppProfile(methods, config.get("message4").AsBoolean(), true, true, new ArrayList<>(),
				false, false, false);
		HashMap<String, AppProfile> profiles = new HashMap<>();
		profiles.put(profileKey, profile);

		EdhocCoapStackFactory.useAsDefault(contexts, sessions, peerKeys, peerCredentials, usedConnectionIds, REPLAY_WINDOW,
				MAX_UNFRAGMENTED);
		endpoint = new EdhocEndpointInfo(ids, credentials, keyPairs, peerKeys, peerCredentials, sessions, usedConnectionIds,
				suites, new HashSet<>(), new HashMap<>(), Constants.TRUST_MODEL_NO_LEARNING, contexts, edhocUri, REPLAY_WINDOW,
				MAX_UNFRAGMENTED, profiles);
	}

	private static OneKey key(CBORObject identity) {
		byte[] d = identity.ContainsKey("d") ? identity.get("d").GetByteString() : null;
		byte[] x = identity.get("x").GetByteString();
		int curve = identity.get("curve").AsInt32();
		if (curve == Constants.CURVE_P256) {
			return SharedSecretCalculation.buildEcdsa256OneKey(d, x, identity.get("y").GetByteString());
		}
		if (curve == Constants.CURVE_Ed25519) return SharedSecretCalculation.buildEd25519OneKey(d, x);
		return SharedSecretCalculation.buildCurve25519OneKey(d, x);
	}

	public static void main(String[] arguments) throws Exception {
		CoapConfig.register();
		Security.insertProviderAt(new EdDSASecurityProvider(), 1);
		CBORObject config = CBORObject.DecodeFromBytes(Files.readAllBytes(Paths.get(arguments[2])));
		if (arguments[0].equals("server")) {
			new Peer(config, "coap://127.0.0.1", EDHOC_PATH).serve(Integer.parseInt(arguments[1]));
		} else {
			String uri = arguments[1] + EDHOC_PATH;
			List<String> steps = List.of(arguments).subList(3, arguments.length);
			new Peer(config, uri, uri).run(arguments[1], steps);
			System.exit(0);
		}
	}

	// ---------------------------------------------------------------- server

	private void serve(int port) throws Exception {
		CoapServer server = new CoapServer(Configuration.getStandard());
		server.addEndpoint(new CoapEndpoint.Builder()
				.setInetSocketAddress(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port)).build());
		CoapResource wellKnown = new CoapResource(".well-known");
		wellKnown.add(new EdhocResource("edhoc", endpoint, ownIds));
		server.add(wellKnown);
		server.add(new Protected("hello") {
			@Override
			void get(CoapExchange exchange) {
				exchange.respond("hello from californium");
			}
		});
		server.add(new Protected("big") {
			@Override
			void get(CoapExchange exchange) {
				exchange.respond(CoAP.ResponseCode.CONTENT, alphabet(3000));
			}
		});
		server.add(new Protected("separate") {
			@Override
			void get(CoapExchange exchange) {
				exchange.accept();
				later(400, () -> exchange.respond("late"));
			}
		});
		server.add(new Protected("store") {
			private volatile byte[] body = Bytes.EMPTY;

			@Override
			void get(CoapExchange exchange) {
				exchange.respond(CoAP.ResponseCode.CONTENT, body);
			}

			@Override
			public void handlePUT(CoapExchange exchange) {
				if (!isProtected(exchange)) return;
				body = exchange.getRequestPayload();
				exchange.respond(CoAP.ResponseCode.CHANGED);
			}
		});
		server.add(new Counter());
		server.start();
		System.out.println("ready");
	}

	/** Refuses whatever came without OSCORE. */
	private abstract static class Protected extends CoapResource {
		Protected(String name) {
			super(name);
		}

		abstract void get(CoapExchange exchange);

		boolean isProtected(CoapExchange exchange) {
			if (exchange.advanced().getRequest().getOptions().hasOscore()) return true;
			exchange.respond(CoAP.ResponseCode.UNAUTHORIZED);
			return false;
		}

		@Override
		public void handleGET(CoapExchange exchange) {
			if (isProtected(exchange)) get(exchange);
		}
	}

	private static final class Counter extends Protected {
		private volatile int count;

		Counter() {
			super("counter");
			setObservable(true);
			getAttributes().setObservable();
			new Timer(true).schedule(new TimerTask() {
				@Override
				public void run() {
					count++;
					changed();
				}
			}, 300, 300);
		}

		@Override
		void get(CoapExchange exchange) {
			exchange.respond("count " + count);
		}
	}

	private static void later(long milliseconds, Runnable action) {
		new Timer(true).schedule(new TimerTask() {
			@Override
			public void run() {
				action.run();
			}
		}, milliseconds);
	}

	// ---------------------------------------------------------------- client

	private void run(String base, List<String> steps) throws Exception {
		boolean combined = config.get("combined").AsBoolean();
		Request first = combined ? request(base, steps.get(0)) : null;
		ClientEdhocExecutor executor = new ClientEdhocExecutor();
		List<Integer> peerSuites = new ArrayList<>();
		int method = config.get("method").AsInt32();
		boolean done = start(executor, method, peerSuites, first);
		if (!done && !executor.getLearnedPeerSupportedCipherSuites().isEmpty()) {
			// Error code 2 named the suites of the peer: once more with one of them (RFC 9528, Section 6.3.1).
			peerSuites = executor.getLearnedPeerSupportedCipherSuites();
			executor = new ClientEdhocExecutor();
			done = start(executor, method, peerSuites, first);
		}
		if (!done) {
			for (int i = 0; i < steps.size(); i++) {
				System.out.println("error EDHOC failed");
			}
			return;
		}
		int next = 0;
		if (combined) {
			print(executor.getAppResponseToCombinedRequest());
			next = 1;
		}
		for (String step : steps.subList(next, steps.size())) {
			try {
				if (step.startsWith("OBSERVE ")) {
					observe(base, step.split(" "));
				} else {
					CoapClient client = new CoapClient();
					client.setTimeout(20000L);
					print(client.advanced(request(base, step)));
				}
			} catch (Exception e) {
				System.out.println("error " + e);
			}
		}
	}

	private boolean start(ClientEdhocExecutor executor, int method, List<Integer> peerSuites, Request first) {
		return first == null ? executor.startEdhocExchangeAsInitiator(method, peerSuites, ownIds, endpoint)
				: executor.startEdhocExchangeAsInitiator(method, peerSuites, ownIds, endpoint, true, first.getURI(),
						first.getCode(), CoAP.Type.CON, first.getPayload());
	}

	private static Request request(String base, String step) {
		String[] words = step.split(" ", 3);
		Request request = new Request(CoAP.Code.valueOf(words[0]), CoAP.Type.CON);
		request.setURI(base + "/" + words[1]);
		request.getOptions().setOscore(Bytes.EMPTY);
		if (words.length == 3) {
			String text = words[2];
			request.setPayload(text.startsWith("@") ? alphabet(Integer.parseInt(text.substring(1))) : text.getBytes());
			request.getOptions().setContentFormat(MediaTypeRegistry.TEXT_PLAIN);
		}
		return request;
	}

	/** Prints the first response and words[2] notifications, then deregisters. */
	private static void observe(String base, String[] words) throws Exception {
		BlockingQueue<CoapResponse> responses = new LinkedBlockingQueue<>();
		Request request = request(base, "GET " + words[1]);
		request.setObserve();
		CoapObserveRelation relation = new CoapClient().observe(request, new CoapHandler() {
			@Override
			public void onLoad(CoapResponse response) {
				responses.add(response);
			}

			@Override
			public void onError() {
				System.err.println("the observation failed");
			}
		});
		StringBuilder line = new StringBuilder();
		CoapResponse response = null;
		for (int i = 0; i <= Integer.parseInt(words[2]); i++) {
			response = responses.poll(3, TimeUnit.SECONDS);
			if (response == null) throw new IllegalStateException("no notification within 3 s after " + i + " responses");
			line.append(i == 0 ? "" : ",").append(hex(response.getPayload()));
		}
		relation.proactiveCancel();
		Thread.sleep(200);
		System.out.println("result " + response.getCode() + " " + line);
	}

	private static void print(CoapResponse response) {
		System.out.println(response == null ? "error no response" : "result " + response.getCode() + " " + hex(response.getPayload()));
	}

	private static byte[] alphabet(int size) {
		byte[] body = new byte[size];
		for (int i = 0; i < size; i++) body[i] = (byte) ('a' + i % 26);
		return body;
	}

	private static String hex(byte[] bytes) {
		StringBuilder text = new StringBuilder();
		if (bytes != null) for (byte b : bytes) text.append(String.format("%02x", b));
		return text.toString();
	}
}
