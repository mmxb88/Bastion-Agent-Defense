"""Stable summary categories; no raw sensor values or attacker attribution."""
LABELS=((1,'Process'),(2,'Network'),(4,'Authentication'),(8,'Integrity'),
        (16,'Startup'),(32,'Services'),(64,'Tasks'),(128,'Signed event'),
        (256,'Visibility'),(512,'Protected files'))
MAX_MASK=1023


def valid_mask(value):
    return type(value) is int and 0<=value<=MAX_MASK


def categories(report):
    mask=256 if report.visibility=='degraded' else 0
    process=report.process
    if process is not None:
        if process.process is not None and (process.process.status=='review' or
                (process.status=='process_visibility_uncertain' and
                 process.process.status=='visibility_uncertain' and process.process.signals)):
            mask|=1
        if process.security_events and process.security_tier in ('review','urgent_review'):
            mask|=128
    if any(x is not None and x.status=='review' for x in (report.tcp,report.host_tcp)):
        mask|=2
    if report.authentication is not None and report.authentication.priority=='review':
        mask|=4
    if report.integrity is not None and report.integrity.status!='matched':
        mask|=8
    if report.persistence is not None:
        for bit,value in ((16,report.persistence.startup),(32,report.persistence.services),(64,report.persistence.tasks)):
            if value.status=='review':
                mask|=bit
        for source,bit in (('startup',16),('services',32),('tasks',64)):
            if source in report.persistence.reference_changed:
                mask|=bit
    if report.protected_files is not None and report.protected_files.status!='matched':
        mask|=512
    return mask


def label(mask):
    if not valid_mask(mask):
        raise ValueError('invalid alert category')
    return ', '.join(name for bit,name in LABELS if mask&bit) or 'Unspecified'
