#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
umask 077
mkdir -p secrets

gen() {
  local f="secrets/$1"
  if [[ -s "$f" ]]; then
    echo "keep     $f"
  else
    openssl rand -hex 24 >"$f"
    echo "created  $f"
  fi
}

gen elastic_password
gen shipper_es_password
gen grafana_es_password
gen grafana_admin_password

if [[ ! -s secrets/kubeconfig ]]; then
  echo "missing  secrets/kubeconfig  (copy the provided kubeconfig here, it is git-ignored)" >&2
  exit 1
fi
chmod 600 secrets/*
echo "ok"
