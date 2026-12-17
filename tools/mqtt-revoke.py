#!/usr/bin/env python3
"""Authenticated MQTT revocation/recovery client; credentials stay out of argv."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import requests

p=argparse.ArgumentParser()
p.add_argument('operation',choices=['revoke','recover','status'])
p.add_argument('--api',required=True)
p.add_argument('--key-file',required=True)
p.add_argument('--device',required=True)
p.add_argument('--request-id',required=True)
p.add_argument('--certificate-serial')
a=p.parse_args()
if not a.api.startswith('https://') or not re.fullmatch(r'kms-[0-9]{1,20}',a.device) or not re.fullmatch(r'[A-Za-z0-9._:-]{1,128}',a.request_id):
    p.error('valid HTTPS API, device and request ID required')
fd=os.open(a.key_file,os.O_RDONLY|os.O_NOFOLLOW)
with os.fdopen(fd) as stream:
    info=os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600:raise ValueError('unsafe operator key file')
    key=stream.read(65).strip()
if not re.fullmatch('[0-9a-f]{64}',key):raise ValueError('invalid operator key')
session=requests.Session();session.headers.update({'X-MQTT-Revocation-Key':key,'User-Agent':'IQ9075-MQTT-Revocation-Client/1.0'})
base=a.api.rstrip('/')+'/api/v1/'
if a.operation=='status':
    result=session.get(base+'mqtt-client-revocations/'+a.device+'/'+a.request_id,timeout=30)
else:
    if not a.certificate_serial:p.error('--certificate-serial required')
    route='mqtt-client-revocations' if a.operation=='revoke' else 'mqtt-client-recoveries'
    result=session.post(base+route+'/'+a.device,json={'request_id':a.request_id,'certificate_serial':a.certificate_serial},timeout=90)
print(json.dumps(result.json(),ensure_ascii=False,indent=2))
result.raise_for_status()
