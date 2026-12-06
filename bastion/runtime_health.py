"""Authenticated readiness adapter for a reference Runtime, local listener only."""
from .runtime import Runtime
from .health import HealthEndpoint
from .health_guard import HealthAdmission


def runtime_health(runtime,key,*,instance,containment_ready):
    """Require all sampled components healthy; callback verifies containment storage."""
    if type(runtime) is not Runtime or not callable(containment_ready):
        raise ValueError('invalid runtime readiness components')

    def ready():
        h=runtime.health()
        return (h.configuration=='healthy' and h.visibility.status=='healthy'
                and h.backup.status=='healthy' and h.context in ('disabled','healthy')
                and containment_ready() is True)

    return HealthAdmission(HealthEndpoint(ready,key,instance=instance),key,instance=instance)
