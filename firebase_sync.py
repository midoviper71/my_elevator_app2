mport requests


class FirebaseSyncError(Exception):
    pass


class FirebaseConflictError(FirebaseSyncError):
    pass
