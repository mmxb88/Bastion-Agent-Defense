"""Authenticated startup for a reference WSGI service; no listener."""
from dataclasses import dataclass
import json
from .integrity import verify
from .containment import _identifier
from .durable import DurableContainment
from .engine import Engine, Policy
from .enforcement import ContainmentGate
from .middleware import BastionMiddleware

MAX_CONFIG = 16384


@dataclass(frozen=True)
class Settings:
    asset: str
    policy: Policy
    capacity: int
    max_ttl: int
    protected_actors: tuple
    protected_assets: tuple
    actor_policy: Policy | None = None


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError('duplicate configuration key')
        result[k] = v
    return result


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('invalid configuration limit')
    return value


def _identities(value):
    if type(value) is not list or len(value) > 128 or not all(_identifier(x) for x in value) or len(set(value)) != len(value):
        raise ValueError('invalid protected identities')
    return tuple(sorted(value))


def load(data, checkpoint, key, *, instance, generation):
    if type(data) is not bytes or len(data) > MAX_CONFIG:
        raise ValueError('invalid configuration size')
    if not verify(data, checkpoint, key, instance=instance, purpose='config', expected_generation=generation):
        raise ValueError('configuration authentication failed')
    try:
        cfg = json.loads(data.decode('utf-8'), object_pairs_hook=_unique)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError('invalid configuration encoding') from exc
    required = {'schema','asset','window','per_peer','global_limit','max_peers','capacity','max_ttl','protected_actors','protected_assets'}
    if type(cfg) is not dict or type(cfg.get('schema')) is not int or cfg['schema'] not in (1, 2):
        raise ValueError('invalid configuration schema')
    if cfg['schema'] == 2:
        required |= {'per_actor', 'max_actors'}
    if set(cfg) != required or not _identifier(cfg['asset']):
        raise ValueError('invalid configuration schema')
    p = Policy(window=_integer(cfg['window'],1,3600), per_peer=_integer(cfg['per_peer'],1,10000), global_limit=_integer(cfg['global_limit'],1,100000), max_peers=_integer(cfg['max_peers'],1,4096))
    if p.per_peer > p.global_limit:
        raise ValueError('inconsistent rate limits')
    actor_policy = None
    if cfg['schema'] == 2:
        actor_limit = _integer(cfg['per_actor'], 1, p.per_peer)
        actor_policy = Policy(window=p.window, per_peer=actor_limit, global_limit=p.global_limit, max_peers=_integer(cfg['max_actors'], 1, 4096))
    return Settings(cfg['asset'], p, _integer(cfg['capacity'],1,4096), _integer(cfg['max_ttl'],1,3600), _identities(cfg['protected_actors']), _identities(cfg['protected_assets']), actor_policy)


def start(app, data, checkpoint, key, *, instance, generation, database):
    """Verify exact bytes, then reopen existing containment; never initialize."""
    cfg = load(data, checkpoint, key, instance=instance, generation=generation)
    backend = DurableContainment(database, instance=instance, capacity=cfg.capacity,
                                 max_ttl=cfg.max_ttl, protected_actors=cfg.protected_actors,
                                 protected_assets=cfg.protected_assets)
    if cfg.actor_policy is not None:
        app = BastionMiddleware(app, Engine(cfg.actor_policy), identity=True)
    return BastionMiddleware(ContainmentGate(app, backend, asset=cfg.asset), Engine(cfg.policy))
