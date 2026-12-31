package dev.kcoap.coap.fuzz

import kotlinx.coroutines.test.TestScope

/** Attackers only: the server's state machines with every kind of request at once. */
internal suspend fun TestScope.datagramServerRound(seed: Long) =
    DatagramRound(this, seed, clients = 0, attackers = 3, mutates = false).run()

/** What any network may do to real clients, beside an attacker: every answer they get has to be their own. */
internal suspend fun TestScope.datagramLossRound(seed: Long) =
    DatagramRound(this, seed, clients = 2, attackers = 1, mutates = false).run()

/** The same with somebody between who changes messages in both directions. */
internal suspend fun TestScope.datagramChangesRound(seed: Long) =
    DatagramRound(this, seed, clients = 2, attackers = 0, mutates = true).run()

/** Real clients on connections that are cut, joined, reset and signaled on, beside attackers: every answer is their own. */
internal suspend fun TestScope.connectionsRound(seed: Long) =
    ConnectionRound(this, seed, clients = 2, attackers = 2, mutates = false).run()

/** The same with somebody on the connections who changes messages in both directions. */
internal suspend fun TestScope.connectionChangesRound(seed: Long) =
    ConnectionRound(this, seed, clients = 2, attackers = 0, mutates = true).run()

/**
 * The same as [datagramLossRound] through a proxy, which a bad network, attackers and clients that leave are all hard
 * on.
 */
internal suspend fun TestScope.proxyLossRound(seed: Long) =
    DatagramRound(this, seed, clients = 2, attackers = 1, mutates = false, isProxied = true).run()

/** The same as [datagramChangesRound] through a proxy, with an attacker. */
internal suspend fun TestScope.proxyChangesRound(seed: Long) =
    DatagramRound(this, seed, clients = 2, attackers = 1, mutates = true, isProxied = true).run()
