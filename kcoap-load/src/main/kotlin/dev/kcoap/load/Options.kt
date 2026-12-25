package dev.kcoap.load

/** The `--name=value` arguments of a command. One nobody asked for is a typo, so [requireAllRead] refuses it. */
class Options private constructor(private val values: Map<String, String>) {
    private val read = HashSet<String>()

    fun text(name: String, default: String): String {
        read += name
        return values[name] ?: default
    }

    fun int(name: String, default: Int): Int = text(name, default.toString()).toInt()

    fun double(name: String, default: Double): Double = text(name, default.toString()).toDouble()

    fun list(name: String, default: String): List<String> = text(name, default).split(',').filter { it.isNotEmpty() }

    fun requireAllRead() {
        val unknown = values.keys - read
        require(unknown.isEmpty()) { "Unknown options: ${unknown.joinToString { "--$it" }}" }
    }

    companion object {
        fun parse(arguments: List<String>): Options = Options(
            arguments.associate { argument ->
                require(argument.startsWith("--") && '=' in argument) { "Expected --name=value, not '$argument'" }
                argument.removePrefix("--").substringBefore('=') to argument.substringAfter('=')
            },
        )
    }
}
