#!/bin/sh
set -eu
: "${TR069_POLICY_URL:?TR069_POLICY_URL is required}"
: "${TR069_POLICY_HOST:?TR069_POLICY_HOST is required}"
printf '%s\n' "$TR069_POLICY_URL" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9/_-]+$' || {
    echo 'Invalid TR069_POLICY_URL' >&2; exit 1;
}
printf '%s\n' "$TR069_POLICY_HOST" | grep -Eq '^[A-Za-z0-9.-]+$' || {
    echo 'Invalid TR069_POLICY_HOST' >&2; exit 1;
}
url_host=$(printf '%s\n' "$TR069_POLICY_URL" | sed -e 's#^https://##' -e 's#/.*##' -e 's/:.*//')
[ "$url_host" = "$TR069_POLICY_HOST" ] || { echo 'Policy URL and TLS hostname differ' >&2; exit 1; }
envsubst '${TR069_POLICY_URL} ${TR069_POLICY_HOST}' \
    < /etc/tr069/tr069-policy.conf.template > /etc/nginx/tr069-policy.conf
