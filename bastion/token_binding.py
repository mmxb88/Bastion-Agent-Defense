"""Binding of the current bearer-token set to witnessed administrative history."""
import hmac
import json
import sqlite3
from contextlib import closing

OPERATIONS=('token-renew-v68','token-revoke-v68')
LEGACY_OPERATIONS=('token-renew','token-revoke')


def commitment(keys,tokens):
    # Independent derived domain; never publish raw bearer tokens.
    key=hmac.digest(keys['admin-command'],b'bastion-local-token-binding-key-v1','sha256')
    data=json.dumps(['bastion-local-token-binding-v1',tokens['allowed'],tokens['contained']],
                    ensure_ascii=True,separators=(',',':')).encode('ascii')
    return hmac.digest(key,data,'sha256').hex()


def verify_binding(journal,checkpoint,keys,tokens):
    """Check latest authenticated token result in the same SQLite read snapshot."""
    cp=checkpoint.read()
    audit=journal._audit
    with closing(sqlite3.connect(audit._path.as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
        db.execute('BEGIN')
        if audit._scan(db,cp)!=cp:
            raise ValueError('unanchored administrative history')
        latest=None
        for (payload,) in db.execute('SELECT payload FROM audit ORDER BY seq LIMIT ?',(audit._capacity,)):
            record=json.loads(payload)
            if type(record) is not list or len(record)!=4:
                raise ValueError('invalid administrative record')
            operation,asset,actor,outcome=record
            if operation in OPERATIONS:
                parts=outcome.split(':')
                if asset!='sample' or actor not in ('allowed','contained') or len(parts) not in (2,3):
                    raise ValueError('invalid token binding record')
                if (len(parts[1])!=64 or any(c not in '0123456789abcdef' for c in parts[1])):
                    raise ValueError('invalid token commitment')
                if parts[0]=='intent' and len(parts)==2:
                    if latest is not None and latest[0]=='intent':
                        raise ValueError('unfinished token intent')
                    latest=('intent',operation,actor,parts[1])
                elif parts[0]=='result' and len(parts)==3:
                    status='renewed' if operation==OPERATIONS[0] else 'revoked'
                    if latest!=('intent',operation,actor,parts[1]) or parts[2]!=status:
                        raise ValueError('unmatched token result')
                    latest=('result',operation,actor,parts[1])
                else:
                    raise ValueError('invalid token binding result')
            elif operation in LEGACY_OPERATIONS and latest is not None:
                raise ValueError('legacy token mutation after binding')
            elif latest is not None and latest[0]=='intent':
                raise ValueError('unfinished token intent')
        if checkpoint.read()!=cp:
            raise ValueError('administrative checkpoint changed')
    if latest is None:
        return False
    if latest[0]!='result' or not hmac.compare_digest(latest[3],commitment(keys,tokens)):
        raise ValueError('token set does not match witnessed history')
    return True
