"""Authenticated startup for a reference WSGI service; no listener."""
from dataclasses import dataclass
import json
from .integrity import verify
from .containment import _identifier
from .durable import DurableContainment
from .engine import Engine, Policy
from .enforcement import ContainmentGate
from .middleware import BastionMiddleware
from .concurrency import ConcurrencyGate
from .horizon import Horizon
from .context_policy import parse_context, check_collector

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
    concurrency: tuple | None = None
    runtime: tuple | None = None
    supervisor: tuple | None = None
    context: tuple | None = None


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
    if type(cfg) is not dict or type(cfg.get('schema')) is not int or cfg['schema'] not in (1, 2, 3, 4, 5, 6):
        raise ValueError('invalid configuration schema')
    if cfg['schema'] >= 2:
        required |= {'per_actor', 'max_actors'}
    if cfg['schema'] >= 3:
        required |= {'max_inflight', 'reserved_inflight', 'reserve_actors'}
    if cfg['schema'] >= 4:
        required |= {'runtime'}
    if cfg['schema'] >= 5:
        required |= {'supervisor'}
    if cfg['schema'] == 6:
        required |= {'context'}
    if set(cfg) != required or not _identifier(cfg['asset']):
        raise ValueError('invalid configuration schema')
    p = Policy(window=_integer(cfg['window'],1,3600), per_peer=_integer(cfg['per_peer'],1,10000), global_limit=_integer(cfg['global_limit'],1,100000), max_peers=_integer(cfg['max_peers'],1,4096))
    if p.per_peer > p.global_limit:
        raise ValueError('inconsistent rate limits')
    actor_policy = None
    if cfg['schema'] >= 2:
        actor_limit = _integer(cfg['per_actor'], 1, p.per_peer)
        actor_policy = Policy(window=p.window, per_peer=actor_limit, global_limit=p.global_limit, max_peers=_integer(cfg['max_actors'], 1, 4096))
    concurrency = None
    if cfg['schema'] >= 3:
        total = _integer(cfg['max_inflight'], 1, 1024)
        reserve = _integer(cfg['reserved_inflight'], 0, total - 1)
        trusted = _identities(cfg['reserve_actors'])
        if bool(reserve) != bool(trusted):
            raise ValueError('inconsistent reserve policy')
        concurrency = (total, reserve, trusted)
    runtime = None
    if cfg['schema'] >= 4:
        options=cfg['runtime']
        names=('window','min_span','min_events','capacity','per_actor','per_asset','distributed_actors')
        if type(options) is not dict or set(options)!=set(names)|{'queue_capacity','backup_interval','allow_empty'}:
            raise ValueError('invalid runtime policy')
        # Explicit quotas and threshold are mandatory in the signed schema.
        if any(type(options[n]) is not int for n in names):
            raise ValueError('invalid horizon policy')
        Horizon(**{n:options[n] for n in names})
        if type(options['allow_empty']) is not bool:
            raise ValueError('invalid bootstrap policy')
        runtime=tuple(options[n] for n in names)+(
            _integer(options['queue_capacity'],1,4096),
            _integer(options['backup_interval'],1,3600),
            options['allow_empty'])
    supervisor = None
    if cfg['schema'] >= 5:
        options=cfg['supervisor']
        if type(options) is not dict or set(options)!={'max_restarts','cooldown','probe_timeout_ms'}:
            raise ValueError('invalid supervisor policy')
        supervisor=(_integer(options['max_restarts'],0,10),
                    _integer(options['cooldown'],0,3600),
                    _integer(options['probe_timeout_ms'],100,5000))
    context=parse_context(cfg['context']) if cfg['schema']==6 else None
    return Settings(cfg['asset'], p, _integer(cfg['capacity'],1,4096), _integer(cfg['max_ttl'],1,3600), _identities(cfg['protected_actors']), _identities(cfg['protected_assets']), actor_policy, concurrency, runtime, supervisor, context)


def start(app, data, checkpoint, key, *, instance, generation, database, denial_collector=None):
    """Verify exact bytes, then reopen existing containment; never initialize."""
    cfg = load(data, checkpoint, key, instance=instance, generation=generation)
    if cfg.context is not None:
        check_collector(denial_collector,cfg.context,instance=instance,asset=cfg.asset,config_key=key)
    backend = DurableContainment(database, instance=instance, capacity=cfg.capacity,
                                 max_ttl=cfg.max_ttl, protected_actors=cfg.protected_actors,
                                 protected_assets=cfg.protected_assets)
    if cfg.concurrency is not None:
        total, reserve, trusted = cfg.concurrency
        app = ConcurrencyGate(app, total=total, reserve=reserve, trusted=trusted)
    if cfg.actor_policy is not None:
        app = BastionMiddleware(app, Engine(cfg.actor_policy), identity=True)
    return BastionMiddleware(ContainmentGate(app, backend, asset=cfg.asset, denial_collector=denial_collector), Engine(cfg.policy))
