package com.orbitssh.core.bridge

import com.orbitssh.core.model.KeychainKey
import com.orbitssh.core.model.RemoteFileEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.orbitssh_core.HostKeyDecision
import uniffi.orbitssh_core.HostKeyInfo
import uniffi.orbitssh_core.HostKeyVerifierCallback
import uniffi.orbitssh_core.OrbitPortForward
import uniffi.orbitssh_core.OrbitSftpSession
import uniffi.orbitssh_core.OrbitSshClient
import uniffi.orbitssh_core.OrbitSshSession
import uniffi.orbitssh_core.SshAuthMethod
import uniffi.orbitssh_core.SshConnectConfig
import uniffi.orbitssh_core.TerminalOutputListener
import uniffi.orbitssh_core.coreVersion
import uniffi.orbitssh_core.generateEd25519Key
import uniffi.orbitssh_core.inspectPrivateKey
import java.io.Closeable
import java.util.UUID

/**
 * Zeroizable SSH credentials backed by [ByteArray] rather than immutable JVM [String]s.
 * Calling [close] overwrites all sensitive byte arrays in-place with zeros.
 */
sealed interface SshCredential : Closeable {
    class Password(val passwordUtf8: ByteArray) : SshCredential {
        override fun close() {
            passwordUtf8.fill(0)
        }
    }

    class PrivateKey(
        val pemUtf8: ByteArray,
        val passphraseUtf8: ByteArray? = null,
    ) : SshCredential {
        override fun close() {
            pemUtf8.fill(0)
            passphraseUtf8?.fill(0)
        }
    }
}

class GeneratedKeyResult(
    val metadata: KeychainKey,
    val privateKeyUtf8: ByteArray,
) : Closeable {
    override fun close() {
        privateKeyUtf8.fill(0)
    }
}

interface HostKeyApproval {
    suspend fun verify(host: String, port: Int, algorithm: String, fingerprintSha256: String): HostKeyDecision
}

open class OrbitCoreBridge {
    private val client: OrbitSshClient by lazy { OrbitSshClient() }

    /**
     * Loads the 6 MB native library off the main thread on first call.
     */
    open suspend fun loadCoreVersion(): String = withContext(Dispatchers.IO) {
        runCatching { coreVersion() }.getOrElse { "unavailable" }
    }

    open suspend fun generateEd25519(name: String, comment: String = "android@orbitssh"): GeneratedKeyResult =
        withContext(Dispatchers.Default) {
            val generated = generateEd25519Key(comment)
            GeneratedKeyResult(
                metadata = KeychainKey(
                    id = "k-${UUID.randomUUID()}",
                    name = name,
                    algorithm = generated.algorithm,
                    fingerprintSha256 = generated.fingerprintSha256,
                    publicKeyOpenSsh = generated.publicKeyOpenssh,
                ),
                privateKeyUtf8 = generated.privateKeyOpenssh,
            )
        }

    open suspend fun inspectAndBuildKeyMetadata(
        name: String,
        pemUtf8: ByteArray,
        passphraseUtf8: ByteArray? = null,
    ): KeychainKey = withContext(Dispatchers.Default) {
        val info = inspectPrivateKey(pemUtf8.copyOf(), passphraseUtf8?.copyOf())
        KeychainKey(
            id = "k-${UUID.randomUUID()}",
            name = name,
            algorithm = info.algorithm,
            fingerprintSha256 = info.fingerprintSha256,
            publicKeyOpenSsh = info.publicKeyOpenssh,
        )
    }

    open suspend fun connect(
        host: String,
        port: Int,
        username: String,
        credential: SshCredential,
        approval: HostKeyApproval,
        jumpSession: OrbitSshSession? = null,
        timeoutSecs: Long = 20L,
    ): OrbitSshSession {
        val auth = when (credential) {
            is SshCredential.Password -> SshAuthMethod.Password(credential.passwordUtf8.copyOf())
            is SshCredential.PrivateKey -> SshAuthMethod.PrivateKey(
                credential.pemUtf8.copyOf(),
                credential.passphraseUtf8?.copyOf(),
            )
        }
        val callback = object : HostKeyVerifierCallback {
            override suspend fun verifyHostKey(
                host: String,
                port: UShort,
                info: HostKeyInfo,
            ): HostKeyDecision {
                return approval.verify(host, port.toInt(), info.algorithm, info.fingerprintSha256)
            }
        }
        val cfg = SshConnectConfig(
            host = host,
            port = port.toUShort(),
            username = username,
            timeoutSecs = timeoutSecs.toULong(),
        )
        return try {
            if (jumpSession != null) {
                client.connectViaJump(jumpSession, cfg, auth, callback)
            } else {
                client.connect(cfg, auth, callback)
            }
        } finally {
            when (auth) {
                is SshAuthMethod.Password -> auth.passwordUtf8.fill(0)
                is SshAuthMethod.PrivateKey -> {
                    auth.pemUtf8.fill(0)
                    auth.passphraseUtf8?.fill(0)
                }
            }
        }
    }

    open suspend fun openShell(
        session: OrbitSshSession,
        cols: Int,
        rows: Int,
        onOutput: (ByteArray) -> Unit,
        onClosed: (String) -> Unit,
    ) {
        session.openShell(
            cols = cols.coerceAtLeast(1).toUInt(),
            rows = rows.coerceAtLeast(1).toUInt(),
            listener = object : TerminalOutputListener {
                override fun onOutput(data: ByteArray) = onOutput(data)
                override fun onClosed(reason: String) = onClosed(reason)
            },
        )
    }

    open suspend fun startLocalForward(
        session: OrbitSshSession,
        bindHost: String,
        localPort: Int,
        remoteHost: String,
        remotePort: Int,
    ): OrbitPortForward {
        return session.startLocalForward(
            bindHost = bindHost,
            localPort = localPort.toUShort(),
            remoteHost = remoteHost,
            remotePort = remotePort.toUShort(),
        )
    }

    open suspend fun listDir(sftp: OrbitSftpSession, path: String): List<RemoteFileEntry> {
        return sftp.listDir(path).map { entry ->
            RemoteFileEntry(
                name = entry.name,
                path = entry.path,
                isDir = entry.isDir,
                sizeBytes = entry.size.toLong(),
                permissions = entry.permissions.toInt(),
            )
        }
    }

    open suspend fun readFileText(
        sftp: OrbitSftpSession,
        path: String,
        maxBytes: Long = 2 * 1024 * 1024,
    ): String {
        return sftp.readFileText(path, maxBytes.toULong())
    }

    open suspend fun writeFileAtomic(sftp: OrbitSftpSession, path: String, content: ByteArray) {
        sftp.writeFileAtomic(path, content)
    }

    open suspend fun mkdir(sftp: OrbitSftpSession, path: String) {
        sftp.mkdir(path)
    }
}
