package dev.kcoap.load

import kotlin.system.exitProcess
import kotlinx.coroutines.runBlocking

private const val USAGE = """Usage: kcoap-load <command> [--name=value ...]

  soak      clients of every kind against one server, for as long as asked, then a check that nothing is left
            --minutes=60 --clients=48 --loss=0.05 --duplicates=0.05 --report=<directory>
  bench     requests per second, latency, CPU time and allocations per request
            --clients=1,16,256 --cases=<names> --seconds=5 --rounds=3
  devices   many devices, each a client with a socket of its own, against a server in another process
            --peers=10000 --way=udp|tcp|ws --protection=none|oscore|edhoc --observe=true --interval=30 --minutes=6
            --heap=512m, and the server's bounds: --deduplication= --reserved= --requests= --connections= --observers=
            --receive-buffer= --handshakes=
  server    the server alone, which 'bench' and 'devices' start themselves

docs/testing.md says how to read what they print."""

fun main(arguments: Array<String>) {
    val command = arguments.firstOrNull()
    val options = Options.parse(arguments.drop(1))
    val succeeded = runBlocking {
        when (command) {
            "soak" -> Soak(options).run()
            "bench" -> Bench(options).run()
            "devices" -> Devices(options).run()
            "server" -> ServerProcess(options).run()
            else -> {
                println(USAGE)
                command == null
            }
        }
    }
    exitProcess(if (succeeded) 0 else 1)
}
