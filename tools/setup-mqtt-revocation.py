#!/usr/bin/env python3
"""Provision only the existing MQTT stack's private revocation credentials.
Run with --vault, --vault-token-file, --portainer, --portainer-token-file,
--endpoint-id and --local-state-dir. Never prints or puts tokens in argv.
Requires requests. Does not revoke certificates or modify other containers.
"""
import argparse
import io
import json
import os
from pathlib import Path
import secrets
import stat
import tarfile
import requests

p = argparse.ArgumentParser()
p.add_argument('--vault', required=True)
p.add_argument('--vault-token-file', required=True)
p.add_argument('--portainer', required=True)
p.add_argument('--portainer-token-file', required=True)
p.add_argument('--endpoint-id', required=True, type=int)
p.add_argument('--local-state-dir', required=True)
a = p.parse_args()

def credential(filename):
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('unsafe credential file')
        value = stream.read(4097).strip()
    if not value or len(value) > 4096 or '\n' in value or '\r' in value:
        raise ValueError('invalid credential file')
    return value

def private_write(path, value):
    temporary = path.with_name('.' + path.name + '-' + secrets.token_hex(8))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write(value + '\n'); stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

directory = Path(a.local_state_dir)
directory.mkdir(mode=0o700, parents=True, exist_ok=True)
info = directory.lstat()
if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
    raise ValueError('unsafe local state directory')
vault = requests.Session()
vault.headers.update({'X-Vault-Token': credential(a.vault_token_file), 'User-Agent': 'IQ9075-MQTT-Revocation-Setup/1.0'})
health = vault.get(a.vault.rstrip('/') + '/v1/sys/health', timeout=20)
health.raise_for_status()
if health.json().get('sealed') is not False:
    raise RuntimeError('Vault must already be unsealed')
policy = '\n'.join([
    'path "pki/cert/*" { capabilities = ["read"] }',
    'path "pki/revoke" { capabilities = ["update"] }',
    'path "pki/crl/pem" { capabilities = ["read"] }',
    'path "pki/crl/rotate" { capabilities = ["read"] }',
    'path "auth/token/lookup-self" { capabilities = ["read"] }',
    'path "auth/token/renew-self" { capabilities = ["update"] }',
])
name = 'mqtt-client-revocation-api'
response = vault.put(a.vault.rstrip('/') + '/v1/sys/policies/acl/' + name, json={'policy': policy}, timeout=20)
response.raise_for_status()
token_path = directory / 'vault-token'
if token_path.exists():
    token = credential(token_path)
    result = requests.get(a.vault.rstrip('/') + '/v1/auth/token/lookup-self',
                          headers={'X-Vault-Token': token, 'User-Agent': 'IQ9075-MQTT-Revocation-Setup/1.0'}, timeout=20)
    result.raise_for_status()
    if result.json()['data']['policies'] != [name]:
        raise RuntimeError('existing token is not the dedicated revocation token')
else:
    result = vault.post(a.vault.rstrip('/') + '/v1/auth/token/create', json={
        'policies': [name], 'no_default_policy': True, 'period': '86400s',
        'renewable': True, 'display_name': name}, timeout=20)
    result.raise_for_status(); token = result.json()['auth']['client_token']; private_write(token_path, token)
operator_path = directory / 'operator.key'
if not operator_path.exists(): private_write(operator_path, secrets.token_hex(32))
operator = credential(operator_path)

port = requests.Session()
port.headers.update({'X-API-Key': credential(a.portainer_token_file), 'User-Agent': 'IQ9075-MQTT-Revocation-Setup/1.0'})
base = a.portainer.rstrip('/') + '/api/endpoints/' + str(a.endpoint_id) + '/docker'
result = port.get(base + '/containers/json', timeout=20); result.raise_for_status()
containers = [item for item in result.json() if '/mqtt-server-mqtt-broker-1' in item.get('Names', [])]
if len(containers) != 1: raise RuntimeError('expected existing MQTT container not found')
buffer = io.BytesIO()
with tarfile.open(fileobj=buffer, mode='w') as archive:
    info = tarfile.TarInfo('mqtt-revocation'); info.type = tarfile.DIRTYPE; info.mode = 0o700
    archive.addfile(info)
    for filename, value in [('operator.key', operator), ('vault-token', token)]:
        data = (value + '\n').encode(); info = tarfile.TarInfo('mqtt-revocation/' + filename)
        info.mode = 0o600; info.size = len(data); archive.addfile(info, io.BytesIO(data))
result = port.put(base + '/containers/' + containers[0]['Id'] + '/archive',
                  params={'path': '/app/commission-state'}, data=buffer.getvalue(),
                  headers={'Content-Type': 'application/x-tar'}, timeout=25)
result.raise_for_status()
code = """const fs=require('fs');const directory='/app/commission-state/mqtt-revocation';
for(const name of ['operator.key','vault-token']){const fd=fs.openSync(directory+'/'+name,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);try{const st=fs.fstatSync(fd);if(st.uid!==0||(st.mode&511)!==384)throw Error('unsafe credentials');fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
for(const name of [directory,'/app/commission-state']){const fd=fs.openSync(name,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
console.log('CREDENTIAL_FILES_DURABLE');"""
result = port.post(base + '/containers/' + containers[0]['Id'] + '/exec', json={
    'Cmd': ['node', '-e', code], 'AttachStdout': True, 'AttachStderr': True}, timeout=20)
result.raise_for_status()
result = port.post(base + '/exec/' + result.json()['Id'] + '/start',
                  json={'Detach': False, 'Tty': False}, timeout=25)
result.raise_for_status()
if b'CREDENTIAL_FILES_DURABLE' not in result.content:
    raise RuntimeError('server credential durability verification failed')
print('Dedicated revocation policy/token and operator key installed in the existing MQTT state volume.')
print('Local private credential directory:', directory)
