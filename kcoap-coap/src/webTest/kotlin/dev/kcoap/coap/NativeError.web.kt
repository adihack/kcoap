package dev.kcoap.coap

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.js

internal actual fun throwNativeError(): Nothing {
    parseNoJson()
    error("JSON.parse took what is no JSON")
}

@OptIn(ExperimentalWasmJsInterop::class)
private fun parseNoJson(): Unit = js("{ JSON.parse('{') }")
