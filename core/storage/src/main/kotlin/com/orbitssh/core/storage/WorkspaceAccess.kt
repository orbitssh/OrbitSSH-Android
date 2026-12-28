package com.orbitssh.core.storage

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

/** A lease is tied to one primary unlock, not just the current unlocked boolean. */
class WorkspaceAccess {
    private var epoch = 0L
    private var primary = false
    private var duress = false
    private var loginEpoch = 0L

    class Lease internal constructor(internal val owner: WorkspaceAccess, internal val epoch: Long) :
        AbstractCoroutineContextElement(Key) {
        companion object Key : CoroutineContext.Key<Lease>
    }

    class LoginLease internal constructor(internal val owner: WorkspaceAccess, internal val id: Long) :
        AbstractCoroutineContextElement(Key) { companion object Key : CoroutineContext.Key<LoginLease> }

    @Synchronized fun beginLogin(): LoginLease {
        if (!primary) throw CancellationException("Primary workspace is not unlocked")
        return LoginLease(this, ++loginEpoch)
    }
    @Synchronized fun invalidateLogin() { loginEpoch++ }

    class DuressLease internal constructor(internal val owner: WorkspaceAccess, internal val epoch: Long) :
        AbstractCoroutineContextElement(Key) { companion object Key : CoroutineContext.Key<DuressLease> }
    @Synchronized fun transition(toPrimary: Boolean, toDuress: Boolean = false) {
        require(!(toPrimary && toDuress))
        epoch++; primary = toPrimary; duress = toDuress
    }
    @Synchronized fun duressLease(): DuressLease {
        if (!duress) throw CancellationException("Not in the alternate workspace")
        return DuressLease(this, epoch)
    }
    @Synchronized fun <T> duressTicket(context: CoroutineContext, block: () -> T): T {
        val captured = context[DuressLease]
        if (!duress || captured == null || captured.owner !== this || captured.epoch != epoch)
            throw CancellationException("Invalid alternate workspace capability")
        context[Job]?.ensureActive()
        return block()
    }
    @Synchronized fun isPrimary(): Boolean = primary
    @Synchronized fun generation(): Long = epoch
    @Synchronized fun lease(): Lease {
        if (!primary) throw CancellationException("Primary workspace is not unlocked")
        return Lease(this, epoch)
    }

    /** Validation and the synchronous DB transaction have the same linearization point as lock. */
    @Synchronized fun <T> commit(context: CoroutineContext, block: () -> T): T {
        val captured = context[Lease]
        val login = context[LoginLease]
        if (!primary || captured == null || captured.owner !== this || captured.epoch != epoch ||
            (login != null && (login.owner !== this || login.id != loginEpoch)))
            throw CancellationException("Workspace changed")
        context[Job]?.ensureActive()
        return block()
    }
}
