package com.orbitssh.core.storage

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.orbitssh.core.model.AppPreferences
import com.orbitssh.core.model.DuressCloudAction
import com.orbitssh.core.model.HostGroup
import com.orbitssh.core.model.HostProfile
import com.orbitssh.core.model.KeychainKey
import com.orbitssh.core.model.KeychainPassword
import com.orbitssh.core.model.KnownHostPin
import com.orbitssh.core.model.OrbitCloudAccountState
import com.orbitssh.core.model.PortForwardRule
import com.orbitssh.core.model.PortForwardType
import com.orbitssh.core.model.SnippetItem
import com.orbitssh.core.model.TerminalThemeId
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.nio.charset.StandardCharsets
import java.util.UUID

data class VaultSnapshot(
    val hosts: List<HostProfile> = emptyList(),
    val knownHostPins: Map<String, KnownHostPin> = emptyMap(),
    val keys: List<KeychainKey> = emptyList(),
    val passwords: List<KeychainPassword> = emptyList(),
    val snippets: List<SnippetItem> = emptyList(),
    val forwards: List<PortForwardRule> = emptyList(),
    val preferences: AppPreferences = AppPreferences(),
    val hasPrimaryLockPassword: Boolean = false,
    val hasDuressPassword: Boolean = false,
    val cloudAccount: OrbitCloudAccountState? = null,
    val hasSavedCloudMasterPassword: Boolean = false,
    val duressCloudAction: DuressCloudAction = DuressCloudAction.NONE,
    val hasDuressCloudTicket: Boolean = false,
    val isDuressProtectionPendingActivation: Boolean = false,
    val mutationRevision: Long = 0L,
)

data class NewSyncedKeyRecord(
    val metadata: KeychainKey,
    val privateKeyUtf8: ByteArray,
)

data class NewSyncedPasswordRecord(
    val metadata: KeychainPassword,
    val passwordUtf8: ByteArray,
)

interface VaultStorage {
    suspend fun loadSnapshot(): VaultSnapshot

    suspend fun upsertHost(host: HostProfile)
    suspend fun deleteHost(hostId: String)
    suspend fun markHostConnected(hostId: String, timestampMs: Long)
    suspend fun saveHostTotpUri(hostId: String, totpUriUtf8: ByteArray)
    suspend fun readHostTotpUriUtf8(hostId: String): ByteArray?
    suspend fun clearHostTotpUri(hostId: String)

    suspend fun pinHostKey(pin: KnownHostPin)
    suspend fun deleteHostPin(trustKey: String)

    suspend fun saveKey(metadata: KeychainKey, privateKeyUtf8: ByteArray)
    suspend fun readPrivateKeyUtf8(keyId: String): ByteArray?
    suspend fun deleteKey(keyId: String)

    suspend fun savePassword(metadata: KeychainPassword, passwordUtf8: ByteArray)
    suspend fun readPasswordUtf8(passwordId: String): ByteArray?
    suspend fun deletePassword(passwordId: String)

    suspend fun upsertSnippet(snippet: SnippetItem)
    suspend fun deleteSnippet(snippetId: String)

    suspend fun upsertForward(rule: PortForwardRule)
    suspend fun deleteForward(ruleId: String)

    suspend fun savePreferences(prefs: AppPreferences)

    suspend fun setPrimaryLockPassword(passwordChars: CharArray)
    suspend fun clearAllLockPasswords()
    suspend fun setDuressPassword(duressChars: CharArray)
    suspend fun clearDuressPassword()
    suspend fun verifyUnlockPassword(attemptChars: CharArray): UnlockMatch
    suspend fun verifyUnlockPasswordThrottled(
        attemptChars: CharArray,
        nowEpochMs: Long = System.currentTimeMillis(),
    ): ThrottledUnlockOutcome

    // ---- Orbit Cloud Encrypted Session & Atomic Merge Persistence ----
    suspend fun getOrCreateDeviceId(): String
    suspend fun saveCloudSession(
        account: OrbitCloudAccountState,
        bearerTokenUtf8: ByteArray,
    )
    suspend fun updateCloudAccountMetadata(account: OrbitCloudAccountState)
    suspend fun readCloudBearerTokenUtf8(): ByteArray?
    suspend fun saveCloudMasterPassword(masterPasswordUtf8: ByteArray)
    suspend fun readCloudMasterPasswordUtf8(): ByteArray?
    suspend fun saveCloudBaselineJson(baselineJsonUtf8: ByteArray)
    suspend fun readCloudBaselineJsonUtf8(): ByteArray?
    suspend fun saveDuressCloudProtection(action: DuressCloudAction, ticketUtf8: ByteArray?)
    suspend fun readDuressCloudTicketUtf8(): ByteArray?
    suspend fun markDuressCloudTicketPendingActivation()
    suspend fun isDuressCloudTicketPendingActivation(): Boolean
    suspend fun clearDuressCloudTicket()
    suspend fun clearCloudSession()

    suspend fun applyMergedCloudVault(
        expectedMutationRevision: Long,
        hosts: List<HostProfile>,
        hostTotpUrisUtf8: Map<String, ByteArray> = emptyMap(),
        keys: List<NewSyncedKeyRecord>,
        passwords: List<NewSyncedPasswordRecord>,
        snippets: List<SnippetItem>,
        forwards: List<PortForwardRule>,
        pins: List<KnownHostPin>,
        updatedAccount: OrbitCloudAccountState,
        newBaselineJsonUtf8: ByteArray,
    ): Boolean
}

class SqliteVaultStorage(
    context: Context,
    private val cipher: SecretCipher = AndroidKeystoreSecretCipher(),
    private val pbkdf2Iterations: Int = AppLockVerifier.DEFAULT_ITERATIONS,
    dbName: String = DB_NAME,
) : VaultStorage {

    private val mutex = Mutex()
    private val helper = object : SQLiteOpenHelper(context.applicationContext, dbName, null, DB_VERSION) {
        override fun onConfigure(db: SQLiteDatabase) {
            super.onConfigure(db)
            db.setForeignKeyConstraintsEnabled(true)
            db.enableWriteAheadLogging()
        }

        override fun onCreate(db: SQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE hosts (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    username TEXT NOT NULL,
                    group_id TEXT NOT NULL,
                    custom_group_raw TEXT,
                    tags_csv TEXT NOT NULL,
                    favorite INTEGER NOT NULL,
                    last_connected_at INTEGER,
                    auth_key_id TEXT,
                    auth_password_id TEXT,
                    jump_host_id TEXT,
                    keepalive_secs INTEGER NOT NULL DEFAULT 15
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE host_totp (
                    host_id TEXT PRIMARY KEY NOT NULL,
                    encrypted_totp_uri BLOB NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE known_host_pins (
                    trust_key TEXT PRIMARY KEY NOT NULL,
                    algorithm TEXT NOT NULL,
                    fingerprint_sha256 TEXT NOT NULL,
                    pinned_at INTEGER NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE ssh_keys (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    algorithm TEXT NOT NULL,
                    fingerprint_sha256 TEXT NOT NULL,
                    public_key_openssh TEXT NOT NULL,
                    encrypted_private_key BLOB NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE ssh_passwords (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    username TEXT NOT NULL,
                    updated_at INTEGER NOT NULL,
                    encrypted_password BLOB NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE snippets (
                    id TEXT PRIMARY KEY NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    command TEXT NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE port_forwards (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    host_id TEXT NOT NULL,
                    bind_host TEXT NOT NULL,
                    local_port INTEGER NOT NULL,
                    remote_host TEXT NOT NULL,
                    remote_port INTEGER NOT NULL,
                    forward_type TEXT NOT NULL DEFAULT 'local'
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE kv_settings (
                    k TEXT PRIMARY KEY NOT NULL,
                    v_text TEXT,
                    v_blob BLOB
                )
                """.trimIndent(),
            )

            // Seed only non-sensitive ops command snippets on initial DB creation (never fake hosts or pins).
            defaultSnippets().forEach { sn ->
                val cv = ContentValues().apply {
                    put("id", sn.id)
                    put("title", sn.title)
                    put("category", sn.category)
                    put("command", sn.command)
                }
                db.insert("snippets", null, cv)
            }
        }

        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
            if (oldVersion < 2) {
                runCatching {
                    db.execSQL("ALTER TABLE hosts ADD COLUMN custom_group_raw TEXT")
                }
            }
            if (oldVersion < 3) {
                runCatching {
                    db.execSQL("ALTER TABLE hosts ADD COLUMN keepalive_secs INTEGER NOT NULL DEFAULT 15")
                }
                runCatching {
                    db.execSQL(
                        """
                        CREATE TABLE IF NOT EXISTS host_totp (
                            host_id TEXT PRIMARY KEY NOT NULL,
                            encrypted_totp_uri BLOB NOT NULL
                        )
                        """.trimIndent(),
                    )
                }
                runCatching {
                    db.execSQL("ALTER TABLE port_forwards ADD COLUMN forward_type TEXT NOT NULL DEFAULT 'local'")
                }
            }
        }
    }

    override suspend fun loadSnapshot(): VaultSnapshot = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            val deviceId = ensureDeviceIdLocked(db)

            val totpHostIds = hashSetOf<String>()
            db.query("host_totp", arrayOf("host_id"), null, null, null, null, null).use { c ->
                while (c.moveToNext()) {
                    totpHostIds += c.getString(0)
                }
            }

            val hosts = mutableListOf<HostProfile>()
            db.query("hosts", null, null, null, null, null, "rowid DESC").use { c ->
                val customGroupCol = c.getColumnIndex("custom_group_raw")
                val keepaliveCol = c.getColumnIndex("keepalive_secs")
                while (c.moveToNext()) {
                    val id = c.getString(c.getColumnIndexOrThrow("id"))
                    val tagsCsv = c.getString(c.getColumnIndexOrThrow("tags_csv")).orEmpty()
                    val lastCol = c.getColumnIndexOrThrow("last_connected_at")
                    val keyCol = c.getColumnIndexOrThrow("auth_key_id")
                    val pwdCol = c.getColumnIndexOrThrow("auth_password_id")
                    val jumpCol = c.getColumnIndexOrThrow("jump_host_id")
                    val customRaw = if (customGroupCol >= 0 && !c.isNull(customGroupCol)) {
                        c.getString(customGroupCol)
                    } else {
                        null
                    }
                    val keepaliveSecs = if (keepaliveCol >= 0 && !c.isNull(keepaliveCol)) {
                        c.getInt(keepaliveCol).coerceIn(0, 300)
                    } else {
                        15
                    }
                    hosts += HostProfile(
                        id = id,
                        name = c.getString(c.getColumnIndexOrThrow("name")),
                        hostname = c.getString(c.getColumnIndexOrThrow("hostname")),
                        port = c.getInt(c.getColumnIndexOrThrow("port")),
                        username = c.getString(c.getColumnIndexOrThrow("username")),
                        group = HostGroup.fromId(customRaw ?: c.getString(c.getColumnIndexOrThrow("group_id"))),
                        customGroupRaw = customRaw,
                        tags = tagsCsv.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                        favorite = c.getInt(c.getColumnIndexOrThrow("favorite")) != 0,
                        lastConnectedAt = if (c.isNull(lastCol)) null else c.getLong(lastCol),
                        authKeyId = if (c.isNull(keyCol)) null else c.getString(keyCol),
                        authPasswordId = if (c.isNull(pwdCol)) null else c.getString(pwdCol),
                        jumpHostId = if (c.isNull(jumpCol)) null else c.getString(jumpCol),
                        keepaliveIntervalSecs = keepaliveSecs,
                        hasTotp = id in totpHostIds,
                    )
                }
            }

            val pins = linkedMapOf<String, KnownHostPin>()
            db.query("known_host_pins", null, null, null, null, null, "pinned_at DESC").use { c ->
                while (c.moveToNext()) {
                    val tk = c.getString(c.getColumnIndexOrThrow("trust_key"))
                    pins[tk] = KnownHostPin(
                        trustKey = tk,
                        algorithm = c.getString(c.getColumnIndexOrThrow("algorithm")),
                        fingerprintSha256 = c.getString(c.getColumnIndexOrThrow("fingerprint_sha256")),
                        pinnedAtEpochMs = c.getLong(c.getColumnIndexOrThrow("pinned_at")),
                    )
                }
            }

            val keys = mutableListOf<KeychainKey>()
            db.query(
                "ssh_keys",
                arrayOf("id", "name", "algorithm", "fingerprint_sha256", "public_key_openssh"),
                null,
                null,
                null,
                null,
                "rowid DESC",
            ).use { c ->
                while (c.moveToNext()) {
                    keys += KeychainKey(
                        id = c.getString(0),
                        name = c.getString(1),
                        algorithm = c.getString(2),
                        fingerprintSha256 = c.getString(3),
                        publicKeyOpenSsh = c.getString(4),
                    )
                }
            }

            val passwords = mutableListOf<KeychainPassword>()
            db.query(
                "ssh_passwords",
                arrayOf("id", "name", "username", "updated_at"),
                null,
                null,
                null,
                null,
                "updated_at DESC",
            ).use { c ->
                while (c.moveToNext()) {
                    passwords += KeychainPassword(
                        id = c.getString(0),
                        name = c.getString(1),
                        username = c.getString(2),
                        updatedAtEpochMs = c.getLong(3),
                    )
                }
            }

            val snippets = mutableListOf<SnippetItem>()
            db.query("snippets", null, null, null, null, null, "rowid ASC").use { c ->
                while (c.moveToNext()) {
                    snippets += SnippetItem(
                        id = c.getString(c.getColumnIndexOrThrow("id")),
                        title = c.getString(c.getColumnIndexOrThrow("title")),
                        category = c.getString(c.getColumnIndexOrThrow("category")),
                        command = c.getString(c.getColumnIndexOrThrow("command")),
                    )
                }
            }

            val forwards = mutableListOf<PortForwardRule>()
            db.query("port_forwards", null, null, null, null, null, "rowid DESC").use { c ->
                val typeCol = c.getColumnIndex("forward_type")
                while (c.moveToNext()) {
                    val fType = if (typeCol >= 0 && !c.isNull(typeCol)) {
                        PortForwardType.fromWire(c.getString(typeCol))
                    } else {
                        PortForwardType.LOCAL
                    }
                    forwards += PortForwardRule(
                        id = c.getString(c.getColumnIndexOrThrow("id")),
                        name = c.getString(c.getColumnIndexOrThrow("name")),
                        hostId = c.getString(c.getColumnIndexOrThrow("host_id")),
                        bindHost = c.getString(c.getColumnIndexOrThrow("bind_host")),
                        localPort = c.getInt(c.getColumnIndexOrThrow("local_port")),
                        remoteHost = c.getString(c.getColumnIndexOrThrow("remote_host")),
                        remotePort = c.getInt(c.getColumnIndexOrThrow("remote_port")),
                        type = fType,
                    )
                }
            }

            val settingsText = mutableMapOf<String, String>()
            var hasPrimaryLock = false
            var hasDuressLock = false
            var hasCloudToken = false
            var hasCloudMasterPwd = false
            var hasDuressTicket = false
            db.query("kv_settings", arrayOf("k", "v_text", "v_blob"), null, null, null, null, null).use { c ->
                while (c.moveToNext()) {
                    val k = c.getString(0)
                    if (!c.isNull(1)) settingsText[k] = c.getString(1)
                    if (k == KEY_LOCK_PRIMARY && !c.isNull(2)) hasPrimaryLock = true
                    if (k == KEY_LOCK_DURESS && !c.isNull(2)) hasDuressLock = true
                    if (k == KEY_CLOUD_TOKEN && !c.isNull(2)) hasCloudToken = true
                    if (k == KEY_CLOUD_MASTER_PWD && !c.isNull(2)) hasCloudMasterPwd = true
                    if (k == KEY_CLOUD_DURESS_TICKET && !c.isNull(2)) hasDuressTicket = true
                }
            }

            val prefs = AppPreferences(
                terminalTheme = TerminalThemeId.fromId(settingsText[KEY_THEME].orEmpty()),
                terminalFontSizeSp = settingsText[KEY_FONT_SP]?.toIntOrNull()?.coerceIn(10, 22) ?: 13,
                biometricEnabled = settingsText[KEY_BIOMETRIC] == "1",
                autoLockTimeoutSeconds = settingsText[KEY_AUTOLOCK_SECS]?.toIntOrNull() ?: 60,
                sftpShowHiddenFiles = settingsText[KEY_SFTP_SHOW_HIDDEN] == "1",
            )

            val cloudEmail = settingsText[KEY_CLOUD_EMAIL]
            val cloudUserId = settingsText[KEY_CLOUD_USER_ID]
            val cloudAccount = if (hasCloudToken && !cloudEmail.isNullOrBlank() && !cloudUserId.isNullOrBlank()) {
                OrbitCloudAccountState(
                    userId = cloudUserId,
                    email = cloudEmail,
                    syncAllowed = settingsText[KEY_CLOUD_SYNC_ALLOWED] == "1",
                    deviceId = deviceId,
                    lastSyncedAtEpochMs = settingsText[KEY_CLOUD_LAST_SYNC_AT]?.toLongOrNull(),
                    lastSyncedEtag = settingsText[KEY_CLOUD_LAST_ETAG]?.takeIf { it.isNotBlank() },
                    lastSyncedVersion = settingsText[KEY_CLOUD_LAST_VERSION]?.toIntOrNull(),
                )
            } else {
                null
            }

            VaultSnapshot(
                hosts = hosts,
                knownHostPins = pins,
                keys = keys,
                passwords = passwords,
                snippets = snippets,
                forwards = forwards,
                preferences = prefs,
                hasPrimaryLockPassword = hasPrimaryLock,
                hasDuressPassword = hasDuressLock,
                cloudAccount = cloudAccount,
                hasSavedCloudMasterPassword = hasCloudMasterPwd,
                duressCloudAction = DuressCloudAction.fromId(settingsText[KEY_CLOUD_DURESS_ACTION]),
                hasDuressCloudTicket = hasDuressTicket,
                isDuressProtectionPendingActivation = hasDuressTicket && settingsText[KEY_CLOUD_DURESS_PENDING] == "1",
                mutationRevision = settingsText[KEY_LOCAL_MUTATION_REV]?.toLongOrNull() ?: 0L,
            )
        }
    }

    override suspend fun upsertHost(host: HostProfile) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.insertWithOnConflict(
                    "hosts",
                    null,
                    hostContentValues(host),
                    SQLiteDatabase.CONFLICT_REPLACE,
                )
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun deleteHost(hostId: String) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.delete("hosts", "id = ?", arrayOf(hostId))
                db.delete("host_totp", "host_id = ?", arrayOf(hostId))
                db.delete("port_forwards", "host_id = ?", arrayOf(hostId))
                val clearJump = ContentValues().apply { putNull("jump_host_id") }
                db.update("hosts", clearJump, "jump_host_id = ?", arrayOf(hostId))
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun saveHostTotpUri(hostId: String, totpUriUtf8: ByteArray) = withContext(Dispatchers.IO) {
        val aad = "host_totp:$hostId".toByteArray(StandardCharsets.UTF_8)
        val encrypted = cipher.encrypt(totpUriUtf8, aad)
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                val cv = ContentValues().apply {
                    put("host_id", hostId)
                    put("encrypted_totp_uri", encrypted)
                }
                db.insertWithOnConflict("host_totp", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun readHostTotpUriUtf8(hostId: String): ByteArray? = withContext(Dispatchers.IO) {
        val blob = mutex.withLock {
            helper.readableDatabase.query(
                "host_totp",
                arrayOf("encrypted_totp_uri"),
                "host_id = ?",
                arrayOf(hostId),
                null,
                null,
                null,
            ).use { c ->
                if (c.moveToFirst()) c.getBlob(0) else null
            }
        } ?: return@withContext null
        cipher.decrypt(blob, "host_totp:$hostId".toByteArray(StandardCharsets.UTF_8))
    }

    override suspend fun clearHostTotpUri(hostId: String) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.delete("host_totp", "host_id = ?", arrayOf(hostId))
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun markHostConnected(hostId: String, timestampMs: Long) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                val cv = ContentValues().apply { put("last_connected_at", timestampMs) }
                db.update("hosts", cv, "id = ?", arrayOf(hostId))
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun pinHostKey(pin: KnownHostPin) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.insertWithOnConflict(
                    "known_host_pins",
                    null,
                    pinContentValues(pin),
                    SQLiteDatabase.CONFLICT_REPLACE,
                )
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun deleteHostPin(trustKey: String) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.delete("known_host_pins", "trust_key = ?", arrayOf(trustKey))
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun saveKey(metadata: KeychainKey, privateKeyUtf8: ByteArray) = withContext(Dispatchers.IO) {
        val aad = "ssh_key:${metadata.id}".toByteArray(StandardCharsets.UTF_8)
        val encrypted = cipher.encrypt(privateKeyUtf8, aad)
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.insertWithOnConflict(
                    "ssh_keys",
                    null,
                    keyContentValues(metadata, encrypted),
                    SQLiteDatabase.CONFLICT_REPLACE,
                )
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun readPrivateKeyUtf8(keyId: String): ByteArray? = withContext(Dispatchers.IO) {
        val blob = mutex.withLock {
            helper.readableDatabase.query(
                "ssh_keys",
                arrayOf("encrypted_private_key"),
                "id = ?",
                arrayOf(keyId),
                null,
                null,
                null,
            ).use { c ->
                if (c.moveToFirst()) c.getBlob(0) else null
            }
        } ?: return@withContext null
        val aad = "ssh_key:$keyId".toByteArray(StandardCharsets.UTF_8)
        cipher.decrypt(blob, aad)
    }

    override suspend fun deleteKey(keyId: String) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.delete("ssh_keys", "id = ?", arrayOf(keyId))
                val clearKey = ContentValues().apply { putNull("auth_key_id") }
                db.update("hosts", clearKey, "auth_key_id = ?", arrayOf(keyId))
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun savePassword(metadata: KeychainPassword, passwordUtf8: ByteArray) = withContext(Dispatchers.IO) {
        val aad = "ssh_pwd:${metadata.id}".toByteArray(StandardCharsets.UTF_8)
        val encrypted = cipher.encrypt(passwordUtf8, aad)
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.insertWithOnConflict(
                    "ssh_passwords",
                    null,
                    passwordContentValues(metadata, encrypted),
                    SQLiteDatabase.CONFLICT_REPLACE,
                )
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun readPasswordUtf8(passwordId: String): ByteArray? = withContext(Dispatchers.IO) {
        val blob = mutex.withLock {
            helper.readableDatabase.query(
                "ssh_passwords",
                arrayOf("encrypted_password"),
                "id = ?",
                arrayOf(passwordId),
                null,
                null,
                null,
            ).use { c ->
                if (c.moveToFirst()) c.getBlob(0) else null
            }
        } ?: return@withContext null
        val aad = "ssh_pwd:$passwordId".toByteArray(StandardCharsets.UTF_8)
        cipher.decrypt(blob, aad)
    }

    override suspend fun deletePassword(passwordId: String) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.delete("ssh_passwords", "id = ?", arrayOf(passwordId))
                val clearPwd = ContentValues().apply { putNull("auth_password_id") }
                db.update("hosts", clearPwd, "auth_password_id = ?", arrayOf(passwordId))
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun upsertSnippet(snippet: SnippetItem) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.insertWithOnConflict(
                    "snippets",
                    null,
                    snippetContentValues(snippet),
                    SQLiteDatabase.CONFLICT_REPLACE,
                )
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun deleteSnippet(snippetId: String) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.delete("snippets", "id = ?", arrayOf(snippetId))
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun upsertForward(rule: PortForwardRule) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.insertWithOnConflict(
                    "port_forwards",
                    null,
                    forwardContentValues(rule),
                    SQLiteDatabase.CONFLICT_REPLACE,
                )
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun deleteForward(ruleId: String) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                db.delete("port_forwards", "id = ?", arrayOf(ruleId))
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            Unit
        }
    }

    override suspend fun savePreferences(prefs: AppPreferences) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                putTextSetting(db, KEY_THEME, prefs.terminalTheme.id)
                putTextSetting(db, KEY_FONT_SP, prefs.terminalFontSizeSp.toString())
                putTextSetting(db, KEY_BIOMETRIC, if (prefs.biometricEnabled) "1" else "0")
                putTextSetting(db, KEY_AUTOLOCK_SECS, prefs.autoLockTimeoutSeconds.toString())
                putTextSetting(db, KEY_SFTP_SHOW_HIDDEN, if (prefs.sftpShowHiddenFiles) "1" else "0")
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        }
    }

    override suspend fun setPrimaryLockPassword(passwordChars: CharArray) = withContext(Dispatchers.Default) {
        val rawRecord = AppLockVerifier.createVerifierRecord(passwordChars, pbkdf2Iterations)
        try {
            mutex.withLock {
                val db = helper.writableDatabase
                val existingDuress = readEncryptedBlobSettingLocked(db, KEY_LOCK_DURESS)
                try {
                    if (existingDuress != null && AppLockVerifier.matches(passwordChars, existingDuress)) {
                        throw IllegalArgumentException("Primary password cannot match duress password")
                    }
                } finally {
                    existingDuress?.fill(0)
                }
                val enc = cipher.encrypt(rawRecord, KEY_LOCK_PRIMARY.toByteArray(StandardCharsets.UTF_8))
                putBlobSetting(db, KEY_LOCK_PRIMARY, enc)
                db.delete("kv_settings", "k IN (?, ?)", arrayOf(KEY_LOCK_FAILED_COUNT, KEY_LOCK_COOLDOWN_UNTIL))
                Unit
            }
        } finally {
            rawRecord.fill(0)
        }
    }

    override suspend fun clearAllLockPasswords() = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.delete(
                "kv_settings",
                "k IN (?, ?, ?, ?)",
                arrayOf(KEY_LOCK_PRIMARY, KEY_LOCK_DURESS, KEY_LOCK_FAILED_COUNT, KEY_LOCK_COOLDOWN_UNTIL),
            )
            putTextSetting(db, KEY_BIOMETRIC, "0")
        }
    }

    override suspend fun setDuressPassword(duressChars: CharArray) = withContext(Dispatchers.Default) {
        val rawRecord = AppLockVerifier.createVerifierRecord(duressChars, pbkdf2Iterations)
        try {
            mutex.withLock {
                val db = helper.writableDatabase
                val primary = readEncryptedBlobSettingLocked(db, KEY_LOCK_PRIMARY)
                    ?: throw IllegalStateException("Configure a primary lock password before setting a duress password")
                try {
                    require(!AppLockVerifier.matches(duressChars, primary)) {
                        "Duress password must differ from primary lock password"
                    }
                } finally {
                    primary.fill(0)
                }
                val enc = cipher.encrypt(rawRecord, KEY_LOCK_DURESS.toByteArray(StandardCharsets.UTF_8))
                putBlobSetting(db, KEY_LOCK_DURESS, enc)
            }
        } finally {
            rawRecord.fill(0)
        }
    }

    override suspend fun clearDuressPassword() = withContext(Dispatchers.IO) {
        mutex.withLock {
            helper.writableDatabase.delete("kv_settings", "k = ?", arrayOf(KEY_LOCK_DURESS))
            Unit
        }
    }

    override suspend fun verifyUnlockPassword(attemptChars: CharArray): UnlockMatch = withContext(Dispatchers.Default) {
        val (primary, duress) = mutex.withLock {
            val db = helper.readableDatabase
            readEncryptedBlobSettingLocked(db, KEY_LOCK_PRIMARY) to readEncryptedBlobSettingLocked(db, KEY_LOCK_DURESS)
        }
        try {
            AppLockVerifier.evaluateUnlock(attemptChars, primary, duress)
        } finally {
            primary?.fill(0)
            duress?.fill(0)
        }
    }

    override suspend fun verifyUnlockPasswordThrottled(
        attemptChars: CharArray,
        nowEpochMs: Long,
    ): ThrottledUnlockOutcome = withContext(Dispatchers.Default) {
        val (primary, duress) = mutex.withLock {
            val db = helper.writableDatabase
            val rawCooldownUntil = readLongSettingLocked(db, KEY_LOCK_COOLDOWN_UNTIL)
            val effectiveCooldownUntil = if (rawCooldownUntil > nowEpochMs + AppLockVerifier.MAX_COOLDOWN_MS) {
                nowEpochMs + AppLockVerifier.MAX_COOLDOWN_MS
            } else {
                rawCooldownUntil
            }
            if (effectiveCooldownUntil != rawCooldownUntil) {
                putTextSetting(db, KEY_LOCK_COOLDOWN_UNTIL, effectiveCooldownUntil.toString())
            }
            if (nowEpochMs < effectiveCooldownUntil) {
                val remainingSecs = ((effectiveCooldownUntil - nowEpochMs + 999L) / 1000L).toInt().coerceAtLeast(1)
                return@withContext ThrottledUnlockOutcome.LockedOut(remainingSecs)
            }
            readEncryptedBlobSettingLocked(db, KEY_LOCK_PRIMARY) to readEncryptedBlobSettingLocked(db, KEY_LOCK_DURESS)
        }

        val outcome = try {
            AppLockVerifier.evaluateUnlock(attemptChars, primary, duress)
        } finally {
            primary?.fill(0)
            duress?.fill(0)
        }

        mutex.withLock {
            val db = helper.writableDatabase
            when (outcome) {
                UnlockMatch.PRIMARY -> {
                    db.delete("kv_settings", "k IN (?, ?)", arrayOf(KEY_LOCK_FAILED_COUNT, KEY_LOCK_COOLDOWN_UNTIL))
                    ThrottledUnlockOutcome.Primary
                }
                UnlockMatch.DURESS -> {
                    db.delete("kv_settings", "k IN (?, ?)", arrayOf(KEY_LOCK_FAILED_COUNT, KEY_LOCK_COOLDOWN_UNTIL))
                    ThrottledUnlockOutcome.Duress
                }
                UnlockMatch.INVALID -> {
                    val nextFailed = readLongSettingLocked(db, KEY_LOCK_FAILED_COUNT).toInt() + 1
                    val waitMs = AppLockVerifier.cooldownMsForFailedCount(nextFailed)
                    putTextSetting(db, KEY_LOCK_FAILED_COUNT, nextFailed.toString())
                    if (waitMs > 0L) {
                        putTextSetting(db, KEY_LOCK_COOLDOWN_UNTIL, (nowEpochMs + waitMs).toString())
                    } else {
                        db.delete("kv_settings", "k = ?", arrayOf(KEY_LOCK_COOLDOWN_UNTIL))
                    }
                    ThrottledUnlockOutcome.Invalid((waitMs / 1000L).toInt())
                }
            }
        }
    }

    override suspend fun getOrCreateDeviceId(): String = withContext(Dispatchers.IO) {
        mutex.withLock {
            ensureDeviceIdLocked(helper.writableDatabase)
        }
    }

    override suspend fun saveCloudSession(
        account: OrbitCloudAccountState,
        bearerTokenUtf8: ByteArray,
    ) = withContext(Dispatchers.IO) {
        val encToken = cipher.encrypt(bearerTokenUtf8, KEY_CLOUD_TOKEN.toByteArray(StandardCharsets.UTF_8))
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                writeCloudAccountSettingsLocked(db, account)
                putBlobSetting(db, KEY_CLOUD_TOKEN, encToken)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        }
    }

    override suspend fun updateCloudAccountMetadata(account: OrbitCloudAccountState) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                writeCloudAccountSettingsLocked(db, account)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        }
    }

    override suspend fun readCloudBearerTokenUtf8(): ByteArray? = withContext(Dispatchers.IO) {
        mutex.withLock {
            readEncryptedBlobSettingLocked(helper.readableDatabase, KEY_CLOUD_TOKEN)
        }
    }

    override suspend fun saveCloudMasterPassword(masterPasswordUtf8: ByteArray) = withContext(Dispatchers.IO) {
        val enc = cipher.encrypt(masterPasswordUtf8, KEY_CLOUD_MASTER_PWD.toByteArray(StandardCharsets.UTF_8))
        mutex.withLock {
            putBlobSetting(helper.writableDatabase, KEY_CLOUD_MASTER_PWD, enc)
        }
    }

    override suspend fun readCloudMasterPasswordUtf8(): ByteArray? = withContext(Dispatchers.IO) {
        mutex.withLock {
            readEncryptedBlobSettingLocked(helper.readableDatabase, KEY_CLOUD_MASTER_PWD)
        }
    }

    override suspend fun saveCloudBaselineJson(baselineJsonUtf8: ByteArray) = withContext(Dispatchers.IO) {
        val enc = cipher.encrypt(baselineJsonUtf8, KEY_CLOUD_BASELINE.toByteArray(StandardCharsets.UTF_8))
        mutex.withLock {
            putBlobSetting(helper.writableDatabase, KEY_CLOUD_BASELINE, enc)
        }
    }

    override suspend fun readCloudBaselineJsonUtf8(): ByteArray? = withContext(Dispatchers.IO) {
        mutex.withLock {
            readEncryptedBlobSettingLocked(helper.readableDatabase, KEY_CLOUD_BASELINE)
        }
    }

    override suspend fun saveDuressCloudProtection(
        action: DuressCloudAction,
        ticketUtf8: ByteArray?,
    ) = withContext(Dispatchers.IO) {
        val encTicket = if (action != DuressCloudAction.NONE && ticketUtf8 != null && ticketUtf8.isNotEmpty()) {
            cipher.encrypt(ticketUtf8, KEY_CLOUD_DURESS_TICKET.toByteArray(StandardCharsets.UTF_8))
        } else {
            null
        }
        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                putTextSetting(db, KEY_CLOUD_DURESS_ACTION, action.name)
                db.delete("kv_settings", "k = ?", arrayOf(KEY_CLOUD_DURESS_PENDING))
                if (encTicket != null) {
                    putBlobSetting(db, KEY_CLOUD_DURESS_TICKET, encTicket)
                } else {
                    db.delete("kv_settings", "k = ?", arrayOf(KEY_CLOUD_DURESS_TICKET))
                }
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        }
    }

    override suspend fun readDuressCloudTicketUtf8(): ByteArray? = withContext(Dispatchers.IO) {
        mutex.withLock {
            readEncryptedBlobSettingLocked(helper.readableDatabase, KEY_CLOUD_DURESS_TICKET)
        }
    }

    override suspend fun markDuressCloudTicketPendingActivation() = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            val hasTicket = db.query(
                "kv_settings",
                arrayOf("v_blob"),
                "k = ?",
                arrayOf(KEY_CLOUD_DURESS_TICKET),
                null,
                null,
                null,
            ).use { c -> c.moveToFirst() && !c.isNull(0) }
            if (hasTicket) {
                putTextSetting(db, KEY_CLOUD_DURESS_PENDING, "1")
            }
        }
    }

    override suspend fun isDuressCloudTicketPendingActivation(): Boolean = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.readableDatabase
            val hasTicket = db.query(
                "kv_settings",
                arrayOf("v_blob"),
                "k = ?",
                arrayOf(KEY_CLOUD_DURESS_TICKET),
                null,
                null,
                null,
            ).use { c -> c.moveToFirst() && !c.isNull(0) }
            if (!hasTicket) return@withLock false
            db.query(
                "kv_settings",
                arrayOf("v_text"),
                "k = ?",
                arrayOf(KEY_CLOUD_DURESS_PENDING),
                null,
                null,
                null,
            ).use { c -> c.moveToFirst() && !c.isNull(0) && c.getString(0) == "1" }
        }
    }

    override suspend fun clearDuressCloudTicket() = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.delete(
                "kv_settings",
                "k IN (?, ?, ?)",
                arrayOf(KEY_CLOUD_DURESS_TICKET, KEY_CLOUD_DURESS_ACTION, KEY_CLOUD_DURESS_PENDING),
            )
            Unit
        }
    }

    override suspend fun clearCloudSession() = withContext(Dispatchers.IO) {
        mutex.withLock {
            val db = helper.writableDatabase
            db.delete(
                "kv_settings",
                "k IN (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                arrayOf(
                    KEY_CLOUD_USER_ID,
                    KEY_CLOUD_EMAIL,
                    KEY_CLOUD_SYNC_ALLOWED,
                    KEY_CLOUD_LAST_SYNC_AT,
                    KEY_CLOUD_LAST_ETAG,
                    KEY_CLOUD_LAST_VERSION,
                    KEY_CLOUD_TOKEN,
                    KEY_CLOUD_MASTER_PWD,
                    KEY_CLOUD_BASELINE,
                ),
            )
            Unit
        }
    }

    override suspend fun applyMergedCloudVault(
        expectedMutationRevision: Long,
        hosts: List<HostProfile>,
        hostTotpUrisUtf8: Map<String, ByteArray>,
        keys: List<NewSyncedKeyRecord>,
        passwords: List<NewSyncedPasswordRecord>,
        snippets: List<SnippetItem>,
        forwards: List<PortForwardRule>,
        pins: List<KnownHostPin>,
        updatedAccount: OrbitCloudAccountState,
        newBaselineJsonUtf8: ByteArray,
    ): Boolean = withContext(Dispatchers.IO) {
        val encryptedTotp = hostTotpUrisUtf8.mapValues { (hostId, uriBytes) ->
            cipher.encrypt(uriBytes, "host_totp:$hostId".toByteArray(StandardCharsets.UTF_8))
        }
        val encryptedKeys = keys.map { rec ->
            rec.metadata to cipher.encrypt(
                rec.privateKeyUtf8,
                "ssh_key:${rec.metadata.id}".toByteArray(StandardCharsets.UTF_8),
            )
        }
        val encryptedPasswords = passwords.map { rec ->
            rec.metadata to cipher.encrypt(
                rec.passwordUtf8,
                "ssh_pwd:${rec.metadata.id}".toByteArray(StandardCharsets.UTF_8),
            )
        }
        val encryptedBaseline = cipher.encrypt(
            newBaselineJsonUtf8,
            KEY_CLOUD_BASELINE.toByteArray(StandardCharsets.UTF_8),
        )

        mutex.withLock {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                val currentRev = readMutationRevisionLocked(db)
                if (currentRev != expectedMutationRevision) {
                    // Do NOT advance KEY_CLOUD_BASELINE or overwrite local tables when CAS fails:
                    // KEY_CLOUD_BASELINE must remain the last common ancestor actually applied to local storage!
                    return@withLock false
                }

                db.delete("hosts", null, null)
                hosts.asReversed().forEach { h ->
                    db.insertWithOnConflict("hosts", null, hostContentValues(h), SQLiteDatabase.CONFLICT_REPLACE)
                }

                db.delete("host_totp", null, null)
                encryptedTotp.forEach { (hostId, enc) ->
                    val cv = ContentValues().apply {
                        put("host_id", hostId)
                        put("encrypted_totp_uri", enc)
                    }
                    db.insertWithOnConflict("host_totp", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
                }

                db.delete("ssh_keys", null, null)
                encryptedKeys.asReversed().forEach { (meta, enc) ->
                    db.insertWithOnConflict("ssh_keys", null, keyContentValues(meta, enc), SQLiteDatabase.CONFLICT_REPLACE)
                }

                db.delete("ssh_passwords", null, null)
                encryptedPasswords.forEach { (meta, enc) ->
                    db.insertWithOnConflict("ssh_passwords", null, passwordContentValues(meta, enc), SQLiteDatabase.CONFLICT_REPLACE)
                }

                db.delete("snippets", null, null)
                snippets.forEach { sn ->
                    db.insertWithOnConflict("snippets", null, snippetContentValues(sn), SQLiteDatabase.CONFLICT_REPLACE)
                }

                db.delete("port_forwards", null, null)
                forwards.asReversed().forEach { f ->
                    db.insertWithOnConflict("port_forwards", null, forwardContentValues(f), SQLiteDatabase.CONFLICT_REPLACE)
                }

                db.delete("known_host_pins", null, null)
                pins.forEach { p ->
                    db.insertWithOnConflict("known_host_pins", null, pinContentValues(p), SQLiteDatabase.CONFLICT_REPLACE)
                }

                writeCloudAccountSettingsLocked(db, updatedAccount)
                putBlobSetting(db, KEY_CLOUD_BASELINE, encryptedBaseline)
                bumpMutationRevisionLocked(db)
                db.setTransactionSuccessful()
                true
            } finally {
                db.endTransaction()
            }
        }
    }

    private fun readLongSettingLocked(db: SQLiteDatabase, key: String): Long {
        return db.query(
            "kv_settings",
            arrayOf("v_text"),
            "k = ?",
            arrayOf(key),
            null,
            null,
            null,
        ).use { c ->
            if (c.moveToFirst() && !c.isNull(0)) c.getString(0).toLongOrNull() ?: 0L else 0L
        }
    }

    private fun readMutationRevisionLocked(db: SQLiteDatabase): Long =
        readLongSettingLocked(db, KEY_LOCAL_MUTATION_REV)

    private fun bumpMutationRevisionLocked(db: SQLiteDatabase) {
        val next = readMutationRevisionLocked(db) + 1L
        putTextSetting(db, KEY_LOCAL_MUTATION_REV, next.toString())
    }

    private fun ensureDeviceIdLocked(db: SQLiteDatabase): String {
        val existing = db.query("kv_settings", arrayOf("v_text"), "k = ?", arrayOf(KEY_DEVICE_ID), null, null, null).use { c ->
            if (c.moveToFirst() && !c.isNull(0)) c.getString(0) else null
        }
        if (!existing.isNullOrBlank()) return existing
        val created = UUID.randomUUID().toString()
        putTextSetting(db, KEY_DEVICE_ID, created)
        return created
    }

    private fun writeCloudAccountSettingsLocked(db: SQLiteDatabase, account: OrbitCloudAccountState) {
        putTextSetting(db, KEY_CLOUD_USER_ID, account.userId)
        putTextSetting(db, KEY_CLOUD_EMAIL, account.email)
        putTextSetting(db, KEY_CLOUD_SYNC_ALLOWED, if (account.syncAllowed) "1" else "0")
        if (account.lastSyncedAtEpochMs != null) {
            putTextSetting(db, KEY_CLOUD_LAST_SYNC_AT, account.lastSyncedAtEpochMs.toString())
        } else {
            db.delete("kv_settings", "k = ?", arrayOf(KEY_CLOUD_LAST_SYNC_AT))
        }
        if (!account.lastSyncedEtag.isNullOrBlank()) {
            putTextSetting(db, KEY_CLOUD_LAST_ETAG, account.lastSyncedEtag.orEmpty())
        } else {
            db.delete("kv_settings", "k = ?", arrayOf(KEY_CLOUD_LAST_ETAG))
        }
        if (account.lastSyncedVersion != null) {
            putTextSetting(db, KEY_CLOUD_LAST_VERSION, account.lastSyncedVersion.toString())
        } else {
            db.delete("kv_settings", "k = ?", arrayOf(KEY_CLOUD_LAST_VERSION))
        }
    }

    private fun hostContentValues(host: HostProfile) = ContentValues().apply {
        put("id", host.id)
        put("name", host.name)
        put("hostname", host.hostname)
        put("port", host.port)
        put("username", host.username)
        put("group_id", host.group.id)
        if (!host.customGroupRaw.isNullOrBlank()) put("custom_group_raw", host.customGroupRaw)
        else putNull("custom_group_raw")
        put("tags_csv", host.tags.joinToString(","))
        put("favorite", if (host.favorite) 1 else 0)
        if (host.lastConnectedAt != null) put("last_connected_at", host.lastConnectedAt)
        else putNull("last_connected_at")
        if (host.authKeyId != null) put("auth_key_id", host.authKeyId) else putNull("auth_key_id")
        if (host.authPasswordId != null) put("auth_password_id", host.authPasswordId) else putNull("auth_password_id")
        if (host.jumpHostId != null) put("jump_host_id", host.jumpHostId) else putNull("jump_host_id")
        put("keepalive_secs", host.keepaliveIntervalSecs.coerceIn(0, 300))
    }

    private fun keyContentValues(metadata: KeychainKey, encrypted: ByteArray) = ContentValues().apply {
        put("id", metadata.id)
        put("name", metadata.name)
        put("algorithm", metadata.algorithm)
        put("fingerprint_sha256", metadata.fingerprintSha256)
        put("public_key_openssh", metadata.publicKeyOpenSsh)
        put("encrypted_private_key", encrypted)
    }

    private fun passwordContentValues(metadata: KeychainPassword, encrypted: ByteArray) = ContentValues().apply {
        put("id", metadata.id)
        put("name", metadata.name)
        put("username", metadata.username)
        put("updated_at", metadata.updatedAtEpochMs)
        put("encrypted_password", encrypted)
    }

    private fun snippetContentValues(snippet: SnippetItem) = ContentValues().apply {
        put("id", snippet.id)
        put("title", snippet.title)
        put("category", snippet.category)
        put("command", snippet.command)
    }

    private fun forwardContentValues(rule: PortForwardRule) = ContentValues().apply {
        put("id", rule.id)
        put("name", rule.name)
        put("host_id", rule.hostId)
        put("bind_host", rule.bindHost)
        put("local_port", rule.localPort)
        put("remote_host", rule.remoteHost)
        put("remote_port", rule.remotePort)
        put("forward_type", rule.type.wire)
    }

    private fun pinContentValues(pin: KnownHostPin) = ContentValues().apply {
        put("trust_key", pin.trustKey)
        put("algorithm", pin.algorithm)
        put("fingerprint_sha256", pin.fingerprintSha256)
        put("pinned_at", if (pin.pinnedAtEpochMs > 0L) pin.pinnedAtEpochMs else System.currentTimeMillis())
    }

    private fun putTextSetting(db: SQLiteDatabase, key: String, value: String) {
        val cv = ContentValues().apply {
            put("k", key)
            put("v_text", value)
            putNull("v_blob")
        }
        db.insertWithOnConflict("kv_settings", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    private fun putBlobSetting(db: SQLiteDatabase, key: String, blob: ByteArray) {
        val cv = ContentValues().apply {
            put("k", key)
            putNull("v_text")
            put("v_blob", blob)
        }
        db.insertWithOnConflict("kv_settings", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    private fun readEncryptedBlobSettingLocked(db: SQLiteDatabase, key: String): ByteArray? {
        val blob = db.query("kv_settings", arrayOf("v_blob"), "k = ?", arrayOf(key), null, null, null).use { c ->
            if (c.moveToFirst() && !c.isNull(0)) c.getBlob(0) else null
        } ?: return null
        return runCatching {
            cipher.decrypt(blob, key.toByteArray(StandardCharsets.UTF_8))
        }.getOrNull()
    }

    companion object {
        private const val DB_NAME = "orbitssh_vault.db"
        private const val DB_VERSION = 3

        private const val KEY_DEVICE_ID = "device_id_v1"
        private const val KEY_THEME = "terminal_theme"
        private const val KEY_FONT_SP = "terminal_font_sp"
        private const val KEY_BIOMETRIC = "biometric_enabled"
        private const val KEY_AUTOLOCK_SECS = "autolock_secs"
        private const val KEY_SFTP_SHOW_HIDDEN = "sftp_show_hidden"
        private const val KEY_LOCK_PRIMARY = "lock_primary_verifier"
        private const val KEY_LOCK_DURESS = "lock_duress_verifier"
        private const val KEY_LOCK_FAILED_COUNT = "lock_failed_attempts"
        private const val KEY_LOCK_COOLDOWN_UNTIL = "lock_cooldown_until_ms"

        private const val KEY_CLOUD_USER_ID = "cloud_user_id"
        private const val KEY_CLOUD_EMAIL = "cloud_email"
        private const val KEY_CLOUD_SYNC_ALLOWED = "cloud_sync_allowed"
        private const val KEY_CLOUD_LAST_SYNC_AT = "cloud_last_sync_at"
        private const val KEY_CLOUD_LAST_ETAG = "cloud_last_etag"
        private const val KEY_CLOUD_LAST_VERSION = "cloud_last_version"
        private const val KEY_CLOUD_TOKEN = "cloud_bearer_token"
        private const val KEY_CLOUD_MASTER_PWD = "cloud_master_pwd"
        private const val KEY_CLOUD_BASELINE = "cloud_baseline_json"
        private const val KEY_CLOUD_DURESS_ACTION = "cloud_duress_action"
        private const val KEY_CLOUD_DURESS_TICKET = "cloud_duress_ticket"
        private const val KEY_CLOUD_DURESS_PENDING = "cloud_duress_pending_activation"
        private const val KEY_LOCAL_MUTATION_REV = "local_mutation_rev"

        fun defaultSnippets(): List<SnippetItem> = listOf(
            SnippetItem("sn-df", "Disk usage", "System", "df -h"),
            SnippetItem("sn-uptime", "System load & uptime", "System", "uptime"),
            SnippetItem("sn-ports", "Listening sockets", "Network", "ss -tulpn"),
            SnippetItem("sn-docker", "Running containers", "Docker", "docker ps --format \"table {{.Names}}\\t{{.Status}}\""),
        )
    }
}

/**
 * Pure JVM encrypted in-memory implementation of [VaultStorage] for fast unit testing.
 * Uses the exact same [SecretCipher] AES-256-GCM + AAD envelope and [AppLockVerifier] PBKDF2 checks.
 */
class InMemoryVaultStorage(
    private val cipher: SecretCipher = JvmAesGcmSecretCipher(),
    private val pbkdf2Iterations: Int = 5_000,
) : VaultStorage {
    private val mutex = Mutex()
    private val deviceId = UUID.randomUUID().toString()
    private val hosts = linkedMapOf<String, HostProfile>()
    private val hostTotps = linkedMapOf<String, ByteArray>()
    private val pins = linkedMapOf<String, KnownHostPin>()
    private val keys = linkedMapOf<String, Pair<KeychainKey, ByteArray>>()
    private val passwords = linkedMapOf<String, Pair<KeychainPassword, ByteArray>>()
    private val snippets = linkedMapOf<String, SnippetItem>().apply {
        SqliteVaultStorage.defaultSnippets().forEach { put(it.id, it) }
    }
    private val forwards = linkedMapOf<String, PortForwardRule>()
    private var prefs = AppPreferences()
    private var encryptedPrimaryVerifier: ByteArray? = null
    private var encryptedDuressVerifier: ByteArray? = null
    private var lockFailedAttempts: Int = 0
    private var lockCooldownUntilMs: Long = 0L
    private var cloudAccount: OrbitCloudAccountState? = null
    private var encryptedCloudToken: ByteArray? = null
    private var encryptedCloudMasterPwd: ByteArray? = null
    private var encryptedCloudBaseline: ByteArray? = null
    private var duressCloudAction: DuressCloudAction = DuressCloudAction.NONE
    private var encryptedDuressTicket: ByteArray? = null
    private var duressPendingActivation: Boolean = false
    private var mutationRevision: Long = 0L

    override suspend fun loadSnapshot(): VaultSnapshot = mutex.withLock {
        VaultSnapshot(
            hosts = hosts.values.map { it.copy(hasTotp = hostTotps.containsKey(it.id)) }.reversed(),
            knownHostPins = pins.toMap(),
            keys = keys.values.map { it.first }.reversed(),
            passwords = passwords.values.map { it.first }.sortedByDescending { it.updatedAtEpochMs },
            snippets = snippets.values.toList(),
            forwards = forwards.values.toList().reversed(),
            preferences = prefs,
            hasPrimaryLockPassword = encryptedPrimaryVerifier != null,
            hasDuressPassword = encryptedDuressVerifier != null,
            cloudAccount = if (encryptedCloudToken != null) cloudAccount else null,
            hasSavedCloudMasterPassword = encryptedCloudMasterPwd != null,
            duressCloudAction = duressCloudAction,
            hasDuressCloudTicket = encryptedDuressTicket != null,
            isDuressProtectionPendingActivation = encryptedDuressTicket != null && duressPendingActivation,
            mutationRevision = mutationRevision,
        )
    }

    override suspend fun upsertHost(host: HostProfile) = mutex.withLock {
        hosts[host.id] = host.copy(hasTotp = hostTotps.containsKey(host.id))
        mutationRevision++
        Unit
    }

    override suspend fun deleteHost(hostId: String) = mutex.withLock {
        hosts.remove(hostId)
        hostTotps.remove(hostId)
        forwards.entries.removeIf { it.value.hostId == hostId }
        hosts.replaceAll { _, h -> if (h.jumpHostId == hostId) h.copy(jumpHostId = null) else h }
        mutationRevision++
        Unit
    }

    override suspend fun saveHostTotpUri(hostId: String, totpUriUtf8: ByteArray) = mutex.withLock {
        hostTotps[hostId] = cipher.encrypt(totpUriUtf8, "host_totp:$hostId".toByteArray(StandardCharsets.UTF_8))
        mutationRevision++
        Unit
    }

    override suspend fun readHostTotpUriUtf8(hostId: String): ByteArray? = mutex.withLock {
        val blob = hostTotps[hostId] ?: return@withLock null
        cipher.decrypt(blob, "host_totp:$hostId".toByteArray(StandardCharsets.UTF_8))
    }

    override suspend fun clearHostTotpUri(hostId: String) = mutex.withLock {
        hostTotps.remove(hostId)
        mutationRevision++
        Unit
    }

    override suspend fun markHostConnected(hostId: String, timestampMs: Long) = mutex.withLock {
        hosts[hostId]?.let {
            hosts[hostId] = it.copy(lastConnectedAt = timestampMs)
            mutationRevision++
        }
        Unit
    }

    override suspend fun pinHostKey(pin: KnownHostPin) = mutex.withLock {
        pins[pin.trustKey] = pin.copy(
            pinnedAtEpochMs = if (pin.pinnedAtEpochMs > 0L) pin.pinnedAtEpochMs else System.currentTimeMillis(),
        )
        mutationRevision++
        Unit
    }

    override suspend fun deleteHostPin(trustKey: String) = mutex.withLock {
        pins.remove(trustKey)
        mutationRevision++
        Unit
    }

    override suspend fun saveKey(metadata: KeychainKey, privateKeyUtf8: ByteArray) = mutex.withLock {
        val aad = "ssh_key:${metadata.id}".toByteArray(StandardCharsets.UTF_8)
        keys[metadata.id] = metadata to cipher.encrypt(privateKeyUtf8, aad)
        mutationRevision++
        Unit
    }

    override suspend fun readPrivateKeyUtf8(keyId: String): ByteArray? = mutex.withLock {
        val blob = keys[keyId]?.second ?: return@withLock null
        cipher.decrypt(blob, "ssh_key:$keyId".toByteArray(StandardCharsets.UTF_8))
    }

    override suspend fun deleteKey(keyId: String) = mutex.withLock {
        keys.remove(keyId)
        hosts.replaceAll { _, h -> if (h.authKeyId == keyId) h.copy(authKeyId = null) else h }
        mutationRevision++
        Unit
    }

    override suspend fun savePassword(metadata: KeychainPassword, passwordUtf8: ByteArray) = mutex.withLock {
        val aad = "ssh_pwd:${metadata.id}".toByteArray(StandardCharsets.UTF_8)
        passwords[metadata.id] = metadata to cipher.encrypt(passwordUtf8, aad)
        mutationRevision++
        Unit
    }

    override suspend fun readPasswordUtf8(passwordId: String): ByteArray? = mutex.withLock {
        val blob = passwords[passwordId]?.second ?: return@withLock null
        cipher.decrypt(blob, "ssh_pwd:$passwordId".toByteArray(StandardCharsets.UTF_8))
    }

    override suspend fun deletePassword(passwordId: String) = mutex.withLock {
        passwords.remove(passwordId)
        hosts.replaceAll { _, h -> if (h.authPasswordId == passwordId) h.copy(authPasswordId = null) else h }
        mutationRevision++
        Unit
    }

    override suspend fun upsertSnippet(snippet: SnippetItem) = mutex.withLock {
        snippets[snippet.id] = snippet
        mutationRevision++
        Unit
    }

    override suspend fun deleteSnippet(snippetId: String) = mutex.withLock {
        snippets.remove(snippetId)
        mutationRevision++
        Unit
    }

    override suspend fun upsertForward(rule: PortForwardRule) = mutex.withLock {
        forwards[rule.id] = rule
        mutationRevision++
        Unit
    }

    override suspend fun deleteForward(ruleId: String) = mutex.withLock {
        forwards.remove(ruleId)
        mutationRevision++
        Unit
    }

    override suspend fun savePreferences(prefs: AppPreferences) = mutex.withLock {
        this.prefs = prefs
    }

    override suspend fun setPrimaryLockPassword(passwordChars: CharArray) = mutex.withLock {
        val raw = AppLockVerifier.createVerifierRecord(passwordChars, pbkdf2Iterations)
        try {
            val existingDuress = encryptedDuressVerifier?.let {
                cipher.decrypt(it, "duress".toByteArray(StandardCharsets.UTF_8))
            }
            try {
                if (existingDuress != null && AppLockVerifier.matches(passwordChars, existingDuress)) {
                    throw IllegalArgumentException("Primary password cannot match duress password")
                }
            } finally {
                existingDuress?.fill(0)
            }
            encryptedPrimaryVerifier = cipher.encrypt(raw, "primary".toByteArray(StandardCharsets.UTF_8))
            lockFailedAttempts = 0
            lockCooldownUntilMs = 0L
        } finally {
            raw.fill(0)
        }
    }

    override suspend fun clearAllLockPasswords() = mutex.withLock {
        encryptedPrimaryVerifier = null
        encryptedDuressVerifier = null
        lockFailedAttempts = 0
        lockCooldownUntilMs = 0L
        prefs = prefs.copy(biometricEnabled = false)
    }

    override suspend fun setDuressPassword(duressChars: CharArray) = mutex.withLock {
        val primaryBlob = encryptedPrimaryVerifier
            ?: throw IllegalStateException("Configure a primary lock password first")
        val primaryRaw = cipher.decrypt(primaryBlob, "primary".toByteArray(StandardCharsets.UTF_8))
        try {
            require(!AppLockVerifier.matches(duressChars, primaryRaw)) {
                "Duress password must differ from primary lock password"
            }
        } finally {
            primaryRaw.fill(0)
        }
        val raw = AppLockVerifier.createVerifierRecord(duressChars, pbkdf2Iterations)
        try {
            encryptedDuressVerifier = cipher.encrypt(raw, "duress".toByteArray(StandardCharsets.UTF_8))
        } finally {
            raw.fill(0)
        }
    }

    override suspend fun clearDuressPassword() = mutex.withLock {
        encryptedDuressVerifier = null
    }

    override suspend fun verifyUnlockPassword(attemptChars: CharArray): UnlockMatch = mutex.withLock {
        val primary = encryptedPrimaryVerifier?.let {
            cipher.decrypt(it, "primary".toByteArray(StandardCharsets.UTF_8))
        }
        val duress = encryptedDuressVerifier?.let {
            cipher.decrypt(it, "duress".toByteArray(StandardCharsets.UTF_8))
        }
        try {
            AppLockVerifier.evaluateUnlock(attemptChars, primary, duress)
        } finally {
            primary?.fill(0)
            duress?.fill(0)
        }
    }

    override suspend fun verifyUnlockPasswordThrottled(
        attemptChars: CharArray,
        nowEpochMs: Long,
    ): ThrottledUnlockOutcome = mutex.withLock {
        if (lockCooldownUntilMs > nowEpochMs + AppLockVerifier.MAX_COOLDOWN_MS) {
            lockCooldownUntilMs = nowEpochMs + AppLockVerifier.MAX_COOLDOWN_MS
        }
        if (nowEpochMs < lockCooldownUntilMs) {
            val remainingSecs = ((lockCooldownUntilMs - nowEpochMs + 999L) / 1000L).toInt().coerceAtLeast(1)
            return@withLock ThrottledUnlockOutcome.LockedOut(remainingSecs)
        }
        val primary = encryptedPrimaryVerifier?.let {
            cipher.decrypt(it, "primary".toByteArray(StandardCharsets.UTF_8))
        }
        val duress = encryptedDuressVerifier?.let {
            cipher.decrypt(it, "duress".toByteArray(StandardCharsets.UTF_8))
        }
        val match = try {
            AppLockVerifier.evaluateUnlock(attemptChars, primary, duress)
        } finally {
            primary?.fill(0)
            duress?.fill(0)
        }
        when (match) {
            UnlockMatch.PRIMARY -> {
                lockFailedAttempts = 0
                lockCooldownUntilMs = 0L
                ThrottledUnlockOutcome.Primary
            }
            UnlockMatch.DURESS -> {
                lockFailedAttempts = 0
                lockCooldownUntilMs = 0L
                ThrottledUnlockOutcome.Duress
            }
            UnlockMatch.INVALID -> {
                lockFailedAttempts++
                val waitMs = AppLockVerifier.cooldownMsForFailedCount(lockFailedAttempts)
                lockCooldownUntilMs = if (waitMs > 0L) nowEpochMs + waitMs else 0L
                ThrottledUnlockOutcome.Invalid((waitMs / 1000L).toInt())
            }
        }
    }

    override suspend fun getOrCreateDeviceId(): String = deviceId

    override suspend fun saveCloudSession(
        account: OrbitCloudAccountState,
        bearerTokenUtf8: ByteArray,
    ) = mutex.withLock {
        cloudAccount = account
        encryptedCloudToken = cipher.encrypt(bearerTokenUtf8, "cloud_token".toByteArray(StandardCharsets.UTF_8))
    }

    override suspend fun updateCloudAccountMetadata(account: OrbitCloudAccountState) = mutex.withLock {
        cloudAccount = account
    }

    override suspend fun readCloudBearerTokenUtf8(): ByteArray? = mutex.withLock {
        encryptedCloudToken?.let { cipher.decrypt(it, "cloud_token".toByteArray(StandardCharsets.UTF_8)) }
    }

    override suspend fun saveCloudMasterPassword(masterPasswordUtf8: ByteArray) = mutex.withLock {
        encryptedCloudMasterPwd = cipher.encrypt(masterPasswordUtf8, "cloud_master_pwd".toByteArray(StandardCharsets.UTF_8))
    }

    override suspend fun readCloudMasterPasswordUtf8(): ByteArray? = mutex.withLock {
        encryptedCloudMasterPwd?.let { cipher.decrypt(it, "cloud_master_pwd".toByteArray(StandardCharsets.UTF_8)) }
    }

    override suspend fun saveCloudBaselineJson(baselineJsonUtf8: ByteArray) = mutex.withLock {
        encryptedCloudBaseline = cipher.encrypt(baselineJsonUtf8, "cloud_baseline".toByteArray(StandardCharsets.UTF_8))
    }

    override suspend fun readCloudBaselineJsonUtf8(): ByteArray? = mutex.withLock {
        encryptedCloudBaseline?.let { cipher.decrypt(it, "cloud_baseline".toByteArray(StandardCharsets.UTF_8)) }
    }

    override suspend fun saveDuressCloudProtection(
        action: DuressCloudAction,
        ticketUtf8: ByteArray?,
    ) = mutex.withLock {
        duressCloudAction = action
        duressPendingActivation = false
        encryptedDuressTicket = if (action != DuressCloudAction.NONE && ticketUtf8 != null && ticketUtf8.isNotEmpty()) {
            cipher.encrypt(ticketUtf8, "cloud_duress_ticket".toByteArray(StandardCharsets.UTF_8))
        } else {
            null
        }
    }

    override suspend fun readDuressCloudTicketUtf8(): ByteArray? = mutex.withLock {
        encryptedDuressTicket?.let {
            cipher.decrypt(it, "cloud_duress_ticket".toByteArray(StandardCharsets.UTF_8))
        }
    }

    override suspend fun markDuressCloudTicketPendingActivation() = mutex.withLock {
        if (encryptedDuressTicket != null) {
            duressPendingActivation = true
        }
    }

    override suspend fun isDuressCloudTicketPendingActivation(): Boolean = mutex.withLock {
        encryptedDuressTicket != null && duressPendingActivation
    }

    override suspend fun clearDuressCloudTicket() = mutex.withLock {
        duressCloudAction = DuressCloudAction.NONE
        encryptedDuressTicket = null
        duressPendingActivation = false
    }

    override suspend fun clearCloudSession() = mutex.withLock {
        cloudAccount = null
        encryptedCloudToken = null
        encryptedCloudMasterPwd = null
        encryptedCloudBaseline = null
        if (!duressPendingActivation) {
            duressCloudAction = DuressCloudAction.NONE
            encryptedDuressTicket = null
        }
    }

    override suspend fun applyMergedCloudVault(
        expectedMutationRevision: Long,
        hosts: List<HostProfile>,
        hostTotpUrisUtf8: Map<String, ByteArray>,
        keys: List<NewSyncedKeyRecord>,
        passwords: List<NewSyncedPasswordRecord>,
        snippets: List<SnippetItem>,
        forwards: List<PortForwardRule>,
        pins: List<KnownHostPin>,
        updatedAccount: OrbitCloudAccountState,
        newBaselineJsonUtf8: ByteArray,
    ): Boolean = mutex.withLock {
        if (mutationRevision != expectedMutationRevision) {
            return@withLock false
        }

        this.hostTotps.clear()
        hostTotpUrisUtf8.forEach { (hostId, uriBytes) ->
            this.hostTotps[hostId] = cipher.encrypt(uriBytes, "host_totp:$hostId".toByteArray(StandardCharsets.UTF_8))
        }
        this.hosts.clear()
        hosts.asReversed().forEach { this.hosts[it.id] = it.copy(hasTotp = this.hostTotps.containsKey(it.id)) }

        this.keys.clear()
        keys.asReversed().forEach { rec ->
            val aad = "ssh_key:${rec.metadata.id}".toByteArray(StandardCharsets.UTF_8)
            this.keys[rec.metadata.id] = rec.metadata to cipher.encrypt(rec.privateKeyUtf8, aad)
        }

        this.passwords.clear()
        passwords.forEach { rec ->
            val aad = "ssh_pwd:${rec.metadata.id}".toByteArray(StandardCharsets.UTF_8)
            this.passwords[rec.metadata.id] = rec.metadata to cipher.encrypt(rec.passwordUtf8, aad)
        }

        this.snippets.clear()
        snippets.forEach { this.snippets[it.id] = it }

        this.forwards.clear()
        forwards.asReversed().forEach { this.forwards[it.id] = it }

        this.pins.clear()
        pins.forEach { this.pins[it.trustKey] = it }

        this.cloudAccount = updatedAccount
        this.encryptedCloudBaseline = cipher.encrypt(
            newBaselineJsonUtf8,
            "cloud_baseline".toByteArray(StandardCharsets.UTF_8),
        )
        this.mutationRevision++
        true
    }
}
