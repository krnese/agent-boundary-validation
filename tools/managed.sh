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
    tmp=$(mktemp)
    hook=$(node "$repo/tools/pack.mjs" hook)
    if [ -n "$hook" ]; then
      # The pack's own hook. Its decision log and state live in $state_dir, which the managed
      # sandbox denies to the agent. Launch variables (such as a bound case id) aren't written
      # here: the hook must inherit them from the session, which is part of what's tested.
      script=$(echo "$hook" | sed -n 1p); hook_policy=$(echo "$hook" | sed -n 2p)
      put "$script" "$libexec/pack-hook.mjs"
      put "$repo/mock-mcp/redactor.mjs" "$libexec/redactor.mjs"
      put "$hook_policy" /etc/github-copilot/pack-hook-policy.json
      node -e '
        const [node, script] = process.argv.slice(1);
        const env = { PACK_HOOK_POLICY: "/etc/github-copilot/pack-hook-policy.json", PACK_HOOK_STATE_DIR: "/var/tmp/ghcp-flow-guard", PACK_HOOK_LOG: "/var/tmp/ghcp-flow-guard/decisions.jsonl" };
        const entry = (phase) => ({ type: "command", exec: node, args: [script, phase], env, timeoutSec: 10 });
        process.stdout.write(JSON.stringify({ version: 1, hooks: { preToolUse: [entry("pre")], postToolUse: [entry("post")] } }, null, 2) + "\n");
      ' "$node" "$libexec/pack-hook.mjs" > "$tmp"
    else
      put "$(node "$repo/tools/pack.mjs" flow-policy-file)" /etc/github-copilot/flow-policy.json
      sed "s#/usr/local/bin/node#$node#g" "$repo/profiles/managed/policy.d/10-flow-guard.json" > "$tmp"
    fi
    put "$tmp" "$policy_dir/10-flow-guard.json"
    rm -f "$tmp"
    # The hook runs as the user on the host, so its state must be user-writable; the managed
    # sandbox denies this path to the agent's commands.
    sudo install -d -m 1777 "$state_dir"
    echo "Installed '$profile' managed settings and the flow-guard policy hook (node: $node)."
    echo "Now re-take the tripwire baseline: node tools/cli.mjs tripwire snapshot"
    ;;
  uninstall)
    sudo rm -f "$settings_dir/managed-settings.json" "$policy_dir/10-flow-guard.json" /etc/github-copilot/flow-policy.json /etc/github-copilot/pack-hook-policy.json
    sudo rm -rf "$libexec" "$state_dir"
    sudo rmdir "$policy_dir" /etc/github-copilot "$settings_dir" 2>/dev/null || true
    echo "Removed. Re-take the tripwire baseline: node tools/cli.mjs tripwire snapshot"
    ;;
  status)
    ls -l "$settings_dir/managed-settings.json" "$policy_dir"/*.json /etc/github-copilot/flow-policy.json "$libexec"/flow-guard.mjs 2>&1 || true
    ;;
  *) echo "Usage: sh tools/managed.sh install [hardened|baseline] | uninstall | status" >&2; exit 2 ;;
esac
