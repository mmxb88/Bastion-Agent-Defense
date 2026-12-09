"""Operator-supplied reference configuration, never automatic enrollment."""
from pathlib import Path
from .policy_watch import PolicyWatch
from .distribution_watch import load_distribution_watch


def configure_references(values,*,policy_watch=None,distribution_watch=None):
    """Build all new watches or refuse; existing watches cannot be replaced.

    A path and independently acquired digest must be entered together.
    No mutation of the service, installed files or policy is performed.
    """
    if (type(values) is not tuple or len(values)!=5
            or any(type(v) is not str or len(v)>32767 or '\x00' in v for v in values)):
        raise ValueError('invalid reference fields')
    policy_path,policy_pin,root,manifest,pin=values
    if (policy_path or policy_pin) and policy_watch is not None:
        raise ValueError('existing policy reference cannot be replaced in session')
    if (root or manifest or pin) and distribution_watch is not None:
        raise ValueError('existing distribution reference cannot be replaced in session')
    if bool(policy_path)!=bool(policy_pin):
        raise ValueError('policy path and independent digest required')
    if any((root,manifest,pin)) and not all((root,manifest,pin)):
        raise ValueError('distribution root, manifest and independent digest required')
    if not any(values):
        raise ValueError('no new references supplied')
    policy=PolicyWatch(Path(policy_path),policy_pin) if policy_path else policy_watch
    distribution=load_distribution_watch(Path(root),Path(manifest),pin) if root else distribution_watch
    return policy,distribution
