"""Error hierarchy. Messages must never contain raw PII."""


class CipherError(Exception):
    code = "cipher_error"
    status = 500


class ValidationFailed(CipherError):
    code = "validation_failed"
    status = 422


class AuthenticationFailed(CipherError):
    code = "authentication_failed"
    status = 401


class AccessDenied(CipherError):
    code = "access_denied"
    status = 403


class NotFound(CipherError):
    code = "not_found"
    status = 404


class PolicyViolation(CipherError):
    code = "policy_violation"
    status = 403


class FeatureDisabled(CipherError):
    code = "feature_disabled"
    status = 403


class KeyManagementError(CipherError):
    code = "key_management_error"
    status = 500
