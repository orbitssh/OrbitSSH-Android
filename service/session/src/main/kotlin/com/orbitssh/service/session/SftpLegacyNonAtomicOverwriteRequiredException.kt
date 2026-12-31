package com.orbitssh.service.session

class SftpLegacyNonAtomicOverwriteRequiredException :
    Exception("Legacy SFTP server lacks atomic posix-rename; explicit confirmation is required")
