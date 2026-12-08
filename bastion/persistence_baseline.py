"""Explicit immutable observation reference for restart comparison.

A reference is not a clean-state certificate. No implicit initialization,
replacement, recovery or file writes. Caller supplies trusted storage and a
stable installation identity. HMAC authenticates the reference, but cannot
detect rollback to another authentic reference by itself.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from .containment import _identifier

_SOURCES=('startup','services','tasks')
_LIMITS={'startup':512,'services':4096,'tasks':4096}
_HEX=re.compile(r'[0-9a-f]{64}')
_MAX=1024


@dataclass(frozen=True)
class BaselineComparison:
    changed:tuple


def _canonical(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode('ascii')


class PersistenceBaseline:
    def __init__(self,key,installation):
        if type(key) is not bytes or len(key)!=32 or not _identifier(installation):
            raise ValueError('invalid reference binding')
        context=_canonical(['bastion-persistence-reference-v1',installation])
        self._key=hmac.digest(key,context,'sha256')
        self._binding=hashlib.sha256(context).hexdigest()

    def _digests(self,snapshots,*,partial=False):
        if (type(snapshots) is not dict or not snapshots
                or not set(snapshots)<=set(_SOURCES)
                or (not partial and set(snapshots)!=set(_SOURCES))):
            raise ValueError('complete persistence snapshots required')
        result={}
        for source in _SOURCES:
            if source not in snapshots:
                continue
            rows=snapshots[source]
            if type(rows) is not dict or len(rows)>_LIMITS[source]:
                raise ValueError('invalid source inventory')
            encoded={}
            for identity,digest in rows.items():
                if type(digest) is not bytes or len(digest)!=32:
                    raise ValueError('invalid source digest')
                if source=='startup':
                    if (type(identity) is not tuple or len(identity)!=3
                            or type(identity[0]) is not int or identity[0] not in (256,512)
                            or identity[1] not in ('Run','RunOnce')
                            or type(identity[2]) is not str or len(identity[2])>1024):
                        raise ValueError('invalid startup identity')
                    identity=list(identity)
                elif (type(identity) is not str or not 1<=len(identity)<=256
                      or (source=='tasks' and not _HEX.fullmatch(identity))):
                    raise ValueError('invalid source identity')
                label=hmac.digest(self._key,_canonical([source,identity]),'sha256').hex()
                if label in encoded:
                    raise ValueError('duplicate encoded identity')
                encoded[label]=digest.hex()
            result[source]=hmac.digest(self._key,_canonical([source,encoded]),'sha256').hex()
        return result

    def create(self,snapshots):
        body={'schema':1,'binding':self._binding,'sources':self._digests(snapshots)}
        tag=hmac.digest(self._key,_canonical(body),'sha256').hex()
        return _canonical({'body':body,'tag':tag})

    def _read(self,raw):
        if type(raw) is not bytes or not 1<=len(raw)<=_MAX:
            raise ValueError('invalid reference size')
        def unique(pairs):
            result={}
            for k,v in pairs:
                if k in result:
                    raise ValueError('duplicate reference field')
                result[k]=v
            return result
        envelope=json.loads(raw.decode('ascii'),object_pairs_hook=unique)
        if (type(envelope) is not dict or set(envelope)!={'body','tag'}
                or type(envelope['tag']) is not str or not _HEX.fullmatch(envelope['tag'])):
            raise ValueError('invalid reference envelope')
        body=envelope['body']
        if (type(body) is not dict or set(body)!={'schema','binding','sources'}
                or type(body['schema']) is not int or body['schema']!=1
                or body['binding']!=self._binding or type(body['sources']) is not dict
                or set(body['sources'])!=set(_SOURCES)
                or any(type(v) is not str or not _HEX.fullmatch(v) for v in body['sources'].values())
                or _canonical(envelope)!=raw):
            raise ValueError('invalid reference body')
        if not hmac.compare_digest(hmac.digest(self._key,_canonical(body),'sha256').hex(),envelope['tag']):
            raise ValueError('reference authentication refused')
        return body['sources']

    def compare(self,raw,snapshots):
        previous=self._read(raw)
        current=self._digests(snapshots)
        return BaselineComparison(tuple(source for source in _SOURCES
                                        if not hmac.compare_digest(previous[source],current[source])))

    def compare_partial(self,raw,snapshots):
        """Compare only explicitly supplied valid sources; omission is not absence."""
        previous=self._read(raw)
        current=self._digests(snapshots,partial=True)
        return BaselineComparison(tuple(source for source in _SOURCES if source in current
                                        and not hmac.compare_digest(previous[source],current[source])))
