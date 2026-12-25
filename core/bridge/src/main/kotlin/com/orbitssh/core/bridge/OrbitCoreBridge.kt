package com.orbitssh.core.bridge

import com.orbitssh.core.model.KeychainKey
import com.orbitssh.core.model.RemoteFileEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.orbitssh_core.HostKeyDecision
import uniffi.orbitssh_core.HostKeyInfo
import uniffi.orbitssh_core.HostKeyVerifierCallback
import uniffi.orbitssh_core.OrbitSftpSession
import uniffi.orbitssh_core.OrbitSshClient
import uniffi.orbitssh_core.OrbitSshSession
import uniffi.orbitssh_core.SshAuthMethod
import uniffi.orbitssh_core.SshConnectConfig
import uniffi.orbitssh_core.TerminalOutputListener
import uniffi.orbitssh_core.coreVersion
import uniffi.orbitssh_core.generateEd25519Key
import java.util.UUID

sealed interface SshCredential {
    data class Password(val value: String) : SshCredential
    data class PrivateKey(val pem: String, val passphrase: String? = null) : SshCredential
}

interface HostKeyApproval {
    fun verify(host: String, port: Int, algorithm: String, fingerprintSha256: String): HostKeyDecision
}

class OrbitCoreBridge {
    private val client: OrbitSshClient by lazy { OrbitSshClient() }

    fun getCoreVersion(): String = runCatching { coreVersion() }.getOrElse { "unavailable" }

    suspend fun generateEd25519(name: String, comment: String = "android@orbitssh"): KeychainKey =
        withContext(Dispatchers.Default) {
            val generated = generateEd25519Key(comment)
            KeychainKey(
                id = "k-${UUID.randomUUID()}",
                name = name,
                algorithm = generated.algorithm,
                fingerprintSha256 = generated.fingerprintSha256,
                publicKeyOpenSsh = generated.publicKeyOpenssh,
                privateKeyOpenSsh = generated.privateKeyOpenssh,
            )
        }

    suspend fun connect(
        host: String,
        port: Int,
        username: String,
        credential: SshCredential,
        approval: HostKeyApproval,
        timeoutSecs: Long = 20L,
    ): OrbitSshSession = withContext(Dispatchers.IO) {
        val auth = when (credential) {
            is SshCredential.Password -> SshAuthMethod.Password(credential.value)
            is SshCredential.PrivateKey -> SshAuthMethod.PrivateKey(credential.pem, credential.passphrase)
        }
        val callback = object : HostKeyVerifierCallback {
            override fun verifyHostKey(host: String, port: UShort, info: HostKeyInfo): HostKeyDecision {
                return approval.verify(host, port.toInt(), info.algorithm, info.fingerprintSha256)
            }
        }
        client.connect(
            config = SshConnectConfig(
                host = host,
                port = port.toUShort(),
                username = username,
                timeoutSecs = timeoutSecs.toULong(),
            ),
            auth = auth,
            verifier = callback,
        )
    }

    suspend fun openShell(
        session: OrbitSshSession,
        cols: Int,
        rows: Int,
        onOutput: (ByteArray) -> Unit,
        onClosed: (String) -> Unit,
    ) = withContext(Dispatchers.IO) {
        session.openShell(
            cols = cols.coerceAtLeast(1).toUInt(),
            rows = rows.coerceAtLeast(1).toUInt(),
            listener = object : TerminalOutputListener {
                override fun onOutput(data: ByteArray) = onOutput(data)
                override fun onClosed(reason: String) = onClosed(reason)
            },
        )
    }

    suspend fun listDir(sftp: OrbitSftpSession, path: String): List<RemoteFileEntry> =
        withContext(Dispatchers.IO) {
            sftp.listDir(path).map { entry ->
                RemoteFileEntry(
                    name = entry.name,
                    path = entry.path,
                    isDir = entry.isDir,
                    sizeBytes = entry.size.toLong(),
                    permissions = entry.permissions.toInt(),
                )
            }
        }

    suspend fun readFileText(sftp: OrbitSftpSession, path: String, maxBytes: Long = 2 * 1024 * 1024): String =
        withContext(Dispatchers.IO) {
            sftp.readFileText(path, maxBytes.toULong())
        }

    suspend fun writeFileAtomic(sftp: OrbitSftpSession, path: String, content: ByteArray) =
        withContext(Dispatchers.IO) {
            sftp.writeFileAtomic(path, content)
        }

    suspend fun mkdir(sftp: OrbitSftpSession, path: String) =
        withContext(Dispatchers.IO) {
            sftp.mkdir(path)
        }
}
