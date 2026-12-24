package dev.kcoap.transport.ktor

import io.ktor.network.selector.SelectorManager
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.Job
import kotlinx.io.IOException

/**
 * The selector a connector opens for itself. Its connections wait on it too, and they outlive the connector
 * ([dev.kcoap.transport.Connector.close]), so it closes once the connector and all of them are closed.
 *
 * @throws IOException as [openSelector] does.
 */
internal class SharedSelector {
    /** Completes when [close] was called and every [use] has ended: a job waits for its children. */
    private val users = Job()

    val manager: SelectorManager = openSelector()

    init {
        users.invokeOnCompletion { manager.close() }
    }

    /**
     * Keeps the selector open until the job this returns is completed.
     *
     * @throws IOException when the selector is closed already.
     */
    fun use(): CompletableJob {
        val use = Job(users)
        if (!use.isActive) throw IOException("The connector is closed")
        return use
    }

    /** Lets the selector close as soon as nobody uses it. */
    fun close() {
        users.complete()
    }
}
