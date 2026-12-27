package com.orbitssh.core.bridge

import com.orbitssh.core.model.KeychainKey
import com.orbitssh.core.model.RemoteFileEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.orbitssh_core.DecryptedTeamHostSecret
import uniffi.orbitssh_core.DecryptedTeamHostSummary
import uniffi.orbitssh_core.EncryptedPersonalBlob
import uniffi.orbitssh_core.GeneratedTeamIdentity
import uniffi.orbitssh_core.HostKeyDecision
import uniffi.orbitssh_core.HostKeyInfo
import uniffi.orbitssh_core.HostKeyVerifierCallback
import uniffi.orbitssh_core.LocalVaultSyncInput
import uniffi.orbitssh_core.MergedCloudVaultOutput
import uniffi.orbitssh_core.OrbitPortForward
import uniffi.orbitssh_core.OrbitSftpDownload
import uniffi.orbitssh_core.OrbitSftpSession
import uniffi.orbitssh_core.OrbitSftpUpload
import uniffi.orbitssh_core.OrbitSshClient
import uniffi.orbitssh_core.OrbitSshSession
import uniffi.orbitssh_core.ParsedCloudVault
import uniffi.orbitssh_core.SshAuthMethod
import uniffi.orbitssh_core.SshConnectConfig
import uniffi.orbitssh_core.TerminalOutputListener
import uniffi.orbitssh_core.coreVersion
import uniffi.orbitssh_core.createOrbitTeamIdentity
import uniffi.orbitssh_core.decryptOrbitPersonalPayload
import uniffi.orbitssh_core.decryptOrbitTeamHostSecret
import uniffi.orbitssh_core.decryptOrbitTeamHosts
import uniffi.orbitssh_core.deriveOrbitAuthKey
import uniffi.orbitssh_core.encryptOrbitPersonalPayload
import uniffi.orbitssh_core.generateEd25519Key
import uniffi.orbitssh_core.inspectPrivateKey
import uniffi.orbitssh_core.mergeAndBuildOrbitSyncPayload
import uniffi.orbitssh_core.parseOrbitSyncPayload
import uniffi.orbitssh_core.verifyOrbitTeamIdentity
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
        val pemCopy = pemUtf8.copyOf()
        val passCopy = passphraseUtf8?.copyOf()
        try {
            val info = inspectPrivateKey(pemCopy, passCopy)
            KeychainKey(
                id = "k-${UUID.randomUUID()}",
                name = name,
                algorithm = info.algorithm,
                fingerprintSha256 = info.fingerprintSha256,
                publicKeyOpenSsh = info.publicKeyOpenssh,
            )
        } finally {
            pemCopy.fill(0)
            passCopy?.fill(0)
        }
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

    // ---- SFTP Operations ----

    open suspend fun listDir(sftp: OrbitSftpSession, path: String): List<RemoteFileEntry> {
        return sftp.listDir(path).map { entry ->
            RemoteFileEntry(
                name = entry.name,
                path = entry.path,
                isDir = entry.isDir,
                sizeBytes = entry.size.toLong(),
                permissions = entry.permissions.toInt(),
                modifiedEpochSec = entry.modifiedEpochSec?.toLong(),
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

    open suspend fun beginUploadAtomic(sftp: OrbitSftpSession, remotePath: String): OrbitSftpUpload {
        return sftp.beginUploadAtomic(remotePath)
    }

    open suspend fun beginDownload(sftp: OrbitSftpSession, remotePath: String): OrbitSftpDownload {
        return sftp.beginDownload(remotePath)
    }

    open suspend fun mkdir(sftp: OrbitSftpSession, path: String) {
        sftp.mkdir(path)
    }

    open suspend fun renameEntry(sftp: OrbitSftpSession, oldPath: String, newPath: String) {
        sftp.renameEntry(oldPath, newPath)
    }

    open suspend fun chmod(sftp: OrbitSftpSession, path: String, mode: Int) {
        sftp.chmod(path, mode.toUInt())
    }

    open suspend fun removeEntryRecursive(sftp: OrbitSftpSession, path: String) {
        sftp.removeEntryRecursive(path)
    }

    // ---- Orbit Cloud & Team Zero-Knowledge Crypto + 3-Way Merge ----

    open suspend fun deriveAuthKey(email: String, passwordUtf8: ByteArray): String =
        withContext(Dispatchers.Default) {
            val copy = passwordUtf8.copyOf()
            try {
                deriveOrbitAuthKey(email, copy)
            } finally {
                copy.fill(0)
            }
        }

    open suspend fun decryptPersonalVaultPayload(
        masterPasswordUtf8: ByteArray,
        ivB64: String,
        saltB64: String,
        kdf: String,
        kdfIterations: Int?,
        payloadB64: String,
    ): String = withContext(Dispatchers.Default) {
        val copy = masterPasswordUtf8.copyOf()
        try {
            decryptOrbitPersonalPayload(
                masterPasswordUtf8 = copy,
                ivB64 = ivB64,
                saltB64 = saltB64,
                kdf = kdf,
                kdfIterations = kdfIterations?.toUInt(),
                payloadB64 = payloadB64,
            )
        } finally {
            copy.fill(0)
        }
    }

    open suspend fun encryptPersonalVaultPayload(
        masterPasswordUtf8: ByteArray,
        plaintextJson: String,
        kdfIterations: Int? = null,
    ): EncryptedPersonalBlob = withContext(Dispatchers.Default) {
        val copy = masterPasswordUtf8.copyOf()
        try {
            encryptOrbitPersonalPayload(
                masterPasswordUtf8 = copy,
                plaintextJson = plaintextJson,
                kdfIterations = kdfIterations?.toUInt(),
            )
        } finally {
            copy.fill(0)
        }
    }

    open suspend fun parseSyncPayload(payloadJson: String): ParsedCloudVault =
        withContext(Dispatchers.Default) {
            parseOrbitSyncPayload(payloadJson)
        }

    open suspend fun mergeAndBuildSyncPayload(
        baselinePayloadJson: String?,
        remotePayloadJson: String?,
        remoteSchemaVersion: Int?,
        localSnapshot: LocalVaultSyncInput,
        deviceId: String,
        nowEpochMs: Long,
    ): MergedCloudVaultOutput = withContext(Dispatchers.Default) {
        mergeAndBuildOrbitSyncPayload(
            baselinePayloadJson = baselinePayloadJson,
            remotePayloadJson = remotePayloadJson,
            remoteSchemaVersion = remoteSchemaVersion?.toUInt(),
            localSnapshot = localSnapshot,
            deviceId = deviceId,
            nowEpochMs = nowEpochMs.toULong(),
        )
    }

    open suspend fun createTeamIdentity(
        email: String,
        accountPasswordUtf8: ByteArray,
    ): GeneratedTeamIdentity = withContext(Dispatchers.Default) {
        val copy = accountPasswordUtf8.copyOf()
        try {
            createOrbitTeamIdentity(email, copy)
        } finally {
            copy.fill(0)
        }
    }

    open suspend fun verifyTeamIdentity(
        email: String,
        accountPasswordUtf8: ByteArray,
        publicKeyB64: String,
        encPrivateKeyB64: String,
    ) = withContext(Dispatchers.Default) {
        val copy = accountPasswordUtf8.copyOf()
        try {
            verifyOrbitTeamIdentity(email, copy, publicKeyB64, encPrivateKeyB64)
        } finally {
            copy.fill(0)
        }
    }

    open suspend fun decryptTeamHosts(
        email: String,
        accountPasswordUtf8: ByteArray,
        identityPublicKeyB64: String,
        identityEncPrivateKeyB64: String,
        sealedTeamKeyB64: String,
        vaultCiphertextB64: String?,
        vaultVersion: Long,
    ): List<DecryptedTeamHostSummary> = withContext(Dispatchers.Default) {
        val copy = accountPasswordUtf8.copyOf()
        try {
            decryptOrbitTeamHosts(
                email = email,
                accountPasswordUtf8 = copy,
                identityPublicKeyB64 = identityPublicKeyB64,
                identityEncPrivateKeyB64 = identityEncPrivateKeyB64,
                sealedTeamKeyB64 = sealedTeamKeyB64,
                vaultCiphertextB64 = vaultCiphertextB64,
                vaultVersion = vaultVersion.toULong(),
            )
        } finally {
            copy.fill(0)
        }
    }

    open suspend fun decryptTeamHostSecret(
        email: String,
        accountPasswordUtf8: ByteArray,
        identityPublicKeyB64: String,
        identityEncPrivateKeyB64: String,
        sealedTeamKeyB64: String,
        sealedCredKeyB64: String,
        vaultCiphertextB64: String,
        hostId: String,
    ): DecryptedTeamHostSecret = withContext(Dispatchers.Default) {
        val copy = accountPasswordUtf8.copyOf()
        try {
            decryptOrbitTeamHostSecret(
                email = email,
                accountPasswordUtf8 = copy,
                identityPublicKeyB64 = identityPublicKeyB64,
                identityEncPrivateKeyB64 = identityEncPrivateKeyB64,
                sealedTeamKeyB64 = sealedTeamKeyB64,
                sealedCredKeyB64 = sealedCredKeyB64,
                vaultCiphertextB64 = vaultCiphertextB64,
                hostId = hostId,
            )
        } finally {
            copy.fill(0)
        }
    }
}
