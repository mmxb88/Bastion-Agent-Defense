"""Exact policy binding for the optional context subsystem in schema 6."""
from .containment import _identifier
from .context_telemetry import ContextTelemetry
from .queued_denials import QueuedDenials
from .denial_collector import DenialCollector
from .context_journal import ContextJournal
from .context_review import ContextVerifier


def parse_context(data):
    names=('capacity','retention','verifier_capacity','verifier_window','journal_capacity','key_count')
    limits=(4096,300,4096,300,4096,8)
    if type(data) is not dict or set(data)!=set(names)|{'issuers'}:
        raise ValueError('invalid context policy')
    if not all(type(data[n]) is int and 1<=data[n]<=limit for n,limit in zip(names,limits)):
        raise ValueError('invalid context limits')
    issuers=data['issuers']
    if type(issuers) is not dict or not 1<=len(issuers)<=128:
        raise ValueError('invalid context issuers')
    acl=[]
    for name,entry in issuers.items():
        if not _identifier(name) or type(entry) is not dict or set(entry)!={'assets','roles'}:
            raise ValueError('invalid issuer policy')
        a,r=entry['assets'],entry['roles']
        if (type(a) is not list or not 1<=len(a)<=128 or not all(_identifier(x) for x in a)
                or len(set(a))!=len(a) or type(r) is not list or not 1<=len(r)<=2
                or not all(type(x) is str and x in ('maintenance','concern') for x in r)
                or len(set(r))!=len(r)):
            raise ValueError('invalid issuer ACL')
        acl.append((name,tuple(sorted(a)),tuple(sorted(r))))
    return tuple(data[n] for n in names)+(tuple(sorted(acl)),)


def check_context(context,expected,*,instance,asset,config_key):
    if type(context) is not ContextTelemetry:
        raise ValueError('signed context required')
    j,v,t=context._journal,context._verifier,context._telemetry
    if (type(j) is not ContextJournal or j._anchor._stream!='context-journal-witnessed-rotating'
            or type(v) is not ContextVerifier or t._audience!=instance or v._audience!=instance
            or j._anchor._instance!=instance or set(t._keys)!={'gate'}
            or t._keys['gate'].assets!=frozenset({asset})
            or t._keys['gate'].kinds!=frozenset({'access_denied'})):
        raise ValueError('signed context components mismatch')
    keys={j._key,j._anchor._key,j._witness._key,*j._rotation_keys,*(i.key for i in v._issuers.values()),t._keys['gate'].key}
    if config_key in keys:
        raise ValueError('context key overlaps configuration')
    acl=tuple(sorted((name,tuple(sorted(i.assets)),tuple(sorted(i.roles))) for name,i in v._issuers.items()))
    actual=(context._capacity,context._retention,v._capacity,v._window,j._capacity,len(j._rotation_keys),acl)
    if actual!=expected:
        raise ValueError('signed context policy mismatch')
    j.verify()


def check_collector(queue,expected,*,instance,asset,config_key):
    if type(queue) is not QueuedDenials or type(queue._collector) is not DenialCollector:
        raise ValueError('signed context requires denial queue')
    sink=queue._collector
    context=sink._telemetry
    check_context(context,expected,instance=instance,asset=asset,config_key=config_key)
    if (sink._collector!='gate' or sink._audience!=instance
            or sink._key!=context._telemetry._keys['gate'].key
            or not queue.snapshot()['worker_alive'] or queue.snapshot()['closed']):
        raise ValueError('signed context collector mismatch')
