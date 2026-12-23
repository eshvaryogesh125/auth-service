class AuthError(ValueError):
    """Base class for auth service validation failures."""


class TenantNotFoundError(AuthError):
    pass


class EmailAlreadyExistsError(AuthError):
    pass


class InvalidCredentialsError(AuthError):
    pass


class EmailNotVerifiedError(AuthError):
    pass


class AccountDeactivatedError(AuthError):
    pass


class AccountLockedError(AuthError):
    pass


class PasswordResetRequiredError(AuthError):
    pass


class PasswordPolicyError(AuthError):
    pass


class LastActiveAdminError(AuthError):
    pass


class InvalidTokenError(AuthError):
    pass


class TokenExpiredError(InvalidTokenError):
    pass


class TokenReuseDetectedError(InvalidTokenError):
    pass


class InvalidCurrentPasswordError(AuthError):
    pass


class InvalidOrExpiredTokenError(AuthError):
    pass


class UserNotFoundError(AuthError):
    pass


class InvalidRoleError(AuthError):
    pass


class EmailError(Exception):
    """Base class for email failures."""

class EmailTransientError(EmailError):
    """Worth retrying: 5xx, 429, timeouts, network errors."""

class EmailPermanentError(EmailError):
    """Not worth retrying: bad API key (401/403), invalid sender, 4xx."""