"""
Throttling helpers.

:class:`ExtraThrottlesMixin` adds the throttles a view needs on top of the project's
defaults.

DRF resolves throttling from ``throttle_classes``, which defaults to
``DEFAULT_THROTTLE_CLASSES``: a view that declares the attribute replaces that default
instead of adding to it. The endpoints of this library are exactly the ones a project is
most likely to have tightened, so declaring ``throttle_classes = [AnonRateThrottle]`` on
them silently removed whatever the project had configured -- a ``ScopedRateThrottle``
capping registrations at ``5/min`` gave way to the ``60/min`` ``anon`` rate.

The views declare their own throttles in ``extra_throttle_classes`` instead, and the
mixin appends them to whatever ``throttle_classes`` resolves to. A class already present
in the defaults is not added twice: two instances of the same throttle would consume the
same bucket twice and halve the effective rate.

DRF's semantics are untouched for projects that want full control: overriding
``throttle_classes`` on a subclass still replaces the defaults, and setting
``extra_throttle_classes = ()`` drops the additions of the library.
"""


from django.conf import settings
from rest_framework.throttling import UserRateThrottle


ENDPOINT_SCOPES = frozenset({
    'login', 'registration', 'invitation', 'refresh', 'password_reset', 'password_change',
    'reset_password', 'set_password', 'mfa_setup', 'mfa_activate', 'mfa_verify', 'social_login',
    'social_connect', 'social_accounts', 'social_disconnect', 'social_providers',
})


class EndpointThrottle(UserRateThrottle):
    """Apply a separate DRF budget per operation and authenticated user or anonymous IP."""

    def __init__(self, scope, rate):
        self.scope = 'jwt_allauth_' + scope
        self.rate = rate
        super().__init__()


class ExtraThrottlesMixin:
    # The explanation lives in the module docstring above rather than here. Schema
    # generators describe an endpoint with the first docstring they find along the MRO,
    # and the mixin comes first on every view that uses it: as a class docstring this
    # text became the OpenAPI description of the login, registration, refresh, password
    # and MFA endpoints.
    __doc__ = None

    extra_throttle_classes = ()
    jwt_allauth_scope = None

    def get_throttles(self):
        """
        Build the throttles applied to the request.

        Returns:
            list: Instances of ``throttle_classes`` -- the project defaults unless the
            view overrides them -- followed by the ``extra_throttle_classes`` they do
            not already cover.
        """
        throttles = list(super().get_throttles())
        configured = {type(throttle) for throttle in throttles}
        throttles.extend(
            throttle_class()
            for throttle_class in self.extra_throttle_classes
            if throttle_class not in configured
        )
        rate = getattr(settings, 'JWT_ALLAUTH_THROTTLE_RATES', {}).get(self.jwt_allauth_scope)
        if rate is not None:
            throttles.append(EndpointThrottle(self.jwt_allauth_scope, rate))
        return throttles
