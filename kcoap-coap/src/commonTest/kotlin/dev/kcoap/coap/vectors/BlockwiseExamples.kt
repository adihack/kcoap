// Generated from the text of RFC 7959 by tools/gen_coap_vectors.py. Do not edit by hand.
package dev.kcoap.coap.vectors

/**
 * A figure of RFC 7959 §3 with a line for each message: its method or response code and its block options as the RFC
 * writes them, Block1 first. `...` stands for messages the figure leaves out.
 */
internal class BlockwiseExample(val figure: Int, val title: String, val path: String, val steps: List<String>)

/** RFC 7959 §3.1 to §3.3, without Figures 5 and 6: Figure 4 with a lost message. */
internal val BLOCKWISE_EXAMPLES: List<BlockwiseExample> = listOf(
    BlockwiseExample(2, "Simple Block-Wise GET", "/status", listOf("GET", "2.05 2:0/1/128", "GET 2:1/0/128", "2.05 2:1/1/128", "GET 2:2/0/128", "2.05 2:2/0/128")),
    BlockwiseExample(3, "Block-Wise GET with Early Negotiation", "/status", listOf("GET 2:0/0/64", "2.05 2:0/1/64", "GET 2:1/0/64", "2.05 2:1/1/64", "...", "GET 2:4/0/64", "2.05 2:4/1/64", "GET 2:5/0/64", "2.05 2:5/0/64")),
    BlockwiseExample(4, "Block-Wise GET with Late Negotiation", "/status", listOf("GET", "2.05 2:0/1/128", "GET 2:2/0/64", "2.05 2:2/1/64", "GET 2:3/0/64", "2.05 2:3/1/64", "GET 2:4/0/64", "2.05 2:4/1/64", "GET 2:5/0/64", "2.05 2:5/0/64")),
    BlockwiseExample(7, "Simple Atomic Block-Wise PUT", "/options", listOf("PUT 1:0/1/128", "2.31 1:0/1/128", "PUT 1:1/1/128", "2.31 1:1/1/128", "PUT 1:2/0/128", "2.04 1:2/0/128")),
    BlockwiseExample(8, "Simple Stateless Block-Wise PUT", "/options", listOf("PUT 1:0/1/128", "2.04 1:0/0/128", "PUT 1:1/1/128", "2.04 1:1/0/128", "PUT 1:2/0/128", "2.04 1:2/0/128")),
    BlockwiseExample(9, "Simple Atomic Block-Wise PUT with Negotiation", "/options", listOf("PUT 1:0/1/128", "2.31 1:0/1/32", "PUT 1:4/1/32", "2.31 1:4/1/32", "PUT 1:5/1/32", "2.31 1:5/1/32", "PUT 1:6/0/32", "2.04 1:6/0/32")),
    BlockwiseExample(10, "Atomic Block-Wise POST with Block-Wise Response", "/soap", listOf("POST 1:0/1/128", "2.31 1:0/1/128", "POST 1:1/1/128", "2.31 1:1/1/128", "POST 1:2/0/128", "2.04 1:2/0/128 2:0/1/128", "POST 2:1/0/128", "2.04 2:1/1/128", "POST 2:2/0/128", "2.04 2:2/1/128", "POST 2:3/0/128", "2.04 2:3/0/128")),
    BlockwiseExample(11, "Atomic Block-Wise POST with Block-Wise Response", "/soap", listOf("POST 1:0/1/128", "2.31 1:0/1/128", "POST 1:1/1/128", "2.31 1:1/1/128", "POST 1:2/0/128 2:0/0/64", "2.04 1:2/0/128 2:0/1/64", "POST 2:1/0/64", "2.04 2:1/1/64", "POST 2:2/0/64", "2.04 2:2/1/64", "POST 2:3/0/64", "2.04 2:3/0/64")),
)
