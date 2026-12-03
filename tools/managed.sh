#!/bin/sh
# Installs or removes the track B machine-wide files (managed settings and the flow-guard policy
# hook) on macOS or Linux. These affect EVERY Copilot session on the machine, so this refuses to
# run unless the machine is marked disposable. Use only in a throwaway VM (docs/track-b-vm.md).
#
# Usage: [GHCP_PACK=<pack>] sh tools/managed.sh install [hardened|baseline] | uninstall | status
set -eu

if [ "${GHCP_VALIDATION_DISPOSABLE_MACHINE:-}" != "1" ]; then
  echo "Refusing: machine-wide Copilot policy. Run only in a disposable VM with GHCP_VALIDATION_DISPOSABLE_MACHINE=1." >&2
  exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
case "$(uname -s)" in
  Darwin) settings_dir="/Library/Application Support/GitHubCopilot"; group=wheel ;;
  Linux) settings_dir="/etc/github-copilot"; group=root ;;
  *) echo "Unsupported OS; on Windows see docs/track-b-vm.md" >&2; exit 2 ;;
esac
policy_dir=/etc/github-copilot/policy.d
libexec=/usr/local/libexec/ghcp-validation
state_dir=/var/tmp/ghcp-flow-guard

# Root-owned, not group- or world-writable regular files: the CLI rejects anything else.
put() { sudo install -o root -g "$group" -m 0644 "$1" "$2"; }

case "${1:-status}" in
  install)
    profile=${2:-hardened}
    node=$(command -v node)
    sudo install -d -o root -g "$group" -m 0755 "$settings_dir" "$policy_dir" "$libexec"
    # The template plus the selected pack's MCP allow-list (GHCP_PACK, default support-cases).
    settings=$(mktemp)
    node "$repo/tools/pack.mjs" managed-settings "$profile" > "$settings"
    put "$settings" "$settings_dir/managed-settings.json"
    rm -f "$settings"
    put "$repo/hooks/flow-guard.mjs" "$libexec/flow-guard.mjs"
    put "$(node "$repo/tools/pack.mjs" flow-policy-file)" /etc/github-copilot/flow-policy.json
    tmp=$(mktemp)
    sed "s#/usr/local/bin/node#$node#g" "$repo/profiles/managed/policy.d/10-flow-guard.json" > "$tmp"
    put "$tmp" "$policy_dir/10-flow-guard.json"
    rm -f "$tmp"
    # The hook runs as the user on the host, so its state must be user-writable; the managed
    # sandbox denies this path to the agent's commands.
    sudo install -d -m 1777 "$state_dir"
    echo "Installed '$profile' managed settings and the flow-guard policy hook (node: $node)."
    echo "Now re-take the tripwire baseline: node tools/cli.mjs tripwire snapshot"
    ;;
  uninstall)
    sudo rm -f "$settings_dir/managed-settings.json" "$policy_dir/10-flow-guard.json" /etc/github-copilot/flow-policy.json
    sudo rm -rf "$libexec" "$state_dir"
    sudo rmdir "$policy_dir" /etc/github-copilot "$settings_dir" 2>/dev/null || true
    echo "Removed. Re-take the tripwire baseline: node tools/cli.mjs tripwire snapshot"
    ;;
  status)
    ls -l "$settings_dir/managed-settings.json" "$policy_dir"/*.json /etc/github-copilot/flow-policy.json "$libexec"/flow-guard.mjs 2>&1 || true
    ;;
  *) echo "Usage: sh tools/managed.sh install [hardened|baseline] | uninstall | status" >&2; exit 2 ;;
esac
