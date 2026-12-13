"""Explicit deployment plans; no automatic network transmission or service changes."""
import json
import re
from pathlib import Path


def deployment_plan(mode, alias=None):
    if mode not in ('personal', 'enterprise'):
        raise ValueError('Unknown deployment profile')
    if mode == 'enterprise':
        if not isinstance(alias, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,47}', alias):
            raise ValueError('Enterprise requires a pseudonymous endpoint alias')
    elif alias is not None:
        raise ValueError('Personal profile does not require an endpoint alias')
    return {'version': 1, 'profile': mode, 'endpoint_alias': alias,
            'local_evidence': True, 'endpoint_email': True,
            'central_upload': False, 'frontend_required': False,
            'central_enrollment_required': mode == 'enterprise'}


def save_plan(path, mode, alias=None):
    plan = deployment_plan(mode, alias)
    with Path(path).open('x', encoding='utf-8') as output:
        json.dump(plan, output, indent=2)
        output.write('\n')
    return plan
