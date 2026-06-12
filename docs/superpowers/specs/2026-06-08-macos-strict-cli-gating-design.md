# macOS Strict CLI Gating Design

## Purpose

KEYRING should block normal native CLI usage for guarded tools, not only commands launched with `keyring run`. If Railway is guarded, a direct terminal command such as `railway whoami` must be forced through KEYRING instead of reaching Railway directly.

The first supported platform is macOS. The first fully verified provider is Railway. The design should be provider-shaped enough to add more CLIs later, but the first implementation can ship Railway as the only complete profile.

## Product Claim

When strict gating is active for a CLI:

```text
Calls to the guarded CLI path are forced through KEYRING, and known guarded destination IPs are blocked for direct access except from KEYRING's proxy.
```

This is stronger than proxy environment variables. It does not require the agent to cooperate.

## Non-Goals

- No TLS interception.
- No command-level authorization inside Railway subcommands.
- No attempt to block every copied binary on disk in the first release.
- No claim that DNS/IP destination blocking is as robust as a future Network Extension.
- No system-wide content inspection.

## Enforcement Model

### Layer 1: Privileged Helper

`sudo keyring install` installs a root-owned helper at `/usr/local/libexec/keyring-helper`. The helper is the only privileged entry point. The installer writes a narrow sudoers rule allowing the invoking user to run that helper without further password prompts.

The helper owns system changes:

- create `keyring-jail` user and group
- create `keyring-proxy` user and group
- load and unload KEYRING `pf` anchors
- install and uninstall binary shims
- run gated commands as `keyring-jail`
- start the proxy as `keyring-proxy`
- add and remove resolved destination IPs from the KEYRING `pf` table

### Layer 2: Kernel Jail

`keyring jail up` loads macOS `pf` rules for two identities:

- `keyring-jail` may connect only to `127.0.0.1:<proxy-port>` and `::1:<proxy-port>`.
- `keyring-proxy` may connect to gated destination IPs.
- all other users are blocked from gated destination IPs while those IPs are in the KEYRING table.

The `keyring-jail` rule is the core agent guarantee. A process running as that user cannot bypass KEYRING by unsetting `HTTPS_PROXY`, calling `curl`, using Node fetch, or invoking a moved real binary directly.

### Layer 3: Strict Binary Shim

`keyring gate install railway` replaces the discovered Railway binary with a shim at the same path.

Example layout:

```text
/opt/homebrew/bin/railway                 KEYRING shim
/opt/homebrew/bin/railway.keyring-real    real Railway binary
```

The helper changes the real binary permissions so ordinary users cannot execute it directly. The shim runs:

```bash
keyring run -- /opt/homebrew/bin/railway.keyring-real "$@"
```

`keyring run` invokes the helper, which runs the real binary as `keyring-jail` with:

- `HTTPS_PROXY=http://127.0.0.1:<proxy-port>`
- `HTTP_PROXY=http://127.0.0.1:<proxy-port>`
- a temporary HOME
- copied provider config paths such as `.railway`

This means normal native CLI usage hits KEYRING:

```bash
railway whoami
/opt/homebrew/bin/railway whoami
```

Both resolve to the shim after installation.

### Layer 4: Destination IP Blocks

For each strict gate, KEYRING resolves provider destination hostnames and adds their A/AAAA records to a `pf` table. The table blocks direct connections from every user except `keyring-proxy`.

For Railway, initial concrete hosts should include:

- `backboard.railway.com`
- `backboard.railway.app`
- `api.railway.app`
- any existing known Railway host already used by the proxy demo

The dashboard and server periodically refresh these IPs. Refreshing only adds current IPs; uninstalling a gate removes the IPs that still resolve for that gate unless another active gate needs them.

This layer is a useful hardening layer for direct raw access such as:

```bash
curl https://backboard.railway.com/graphql/v2
node -e "fetch('https://api.railway.app')"
```

It is not perfect because DNS and CDN IPs rotate. The UI should label it as destination IP blocking, not hostname-perfect system filtering.

## State Model

Add or extend core state with two concepts.

### Gated CLI

```json
{
  "name": "railway",
  "binPath": "/opt/homebrew/bin/railway",
  "realPath": "/opt/homebrew/bin/railway.keyring-real",
  "enforcement": "registered | shimmed",
  "configPaths": [".railway"],
  "addedAt": 0,
  "shimmedAt": 0
}
```

### Access Rule

```json
{
  "cli": "railway",
  "enforcement": "real | simulated",
  "direct": "blocked | unblocked",
  "proxy": "requires_approval | allowed | denied",
  "hosts": ["*.railway.com", "*.railway.app"],
  "expandedHosts": ["backboard.railway.com", "backboard.railway.app", "api.railway.app"],
  "proxyGrant": null,
  "lastChangedBy": "dashboard",
  "lastChangedSource": "dashboard",
  "updatedAt": 0
}
```

`direct: blocked` means strict enforcement should be active if the helper and jail are available. `proxy` controls whether KEYRING's proxy path is denied, approval-gated, or temporarily allowed.

## CLI Surface

Initial commands:

```bash
sudo keyring install
keyring uninstall

keyring jail verify
keyring jail up
keyring jail down
keyring jail status

keyring gate add --name railway [--bin /opt/homebrew/bin/railway]
keyring gate install --name railway
keyring gate uninstall --name railway
keyring gate list
keyring gate show --name railway

keyring access block --cli railway
keyring access unblock --cli railway
keyring access proxy --cli railway --proxy requires_approval
keyring access proxy --cli railway --proxy allowed
keyring access proxy --cli railway --proxy denied
```

The command names may be adjusted to match existing parser style, but the implementation should use one flag name for proxy state everywhere.

## Dashboard Surface

The dashboard should show four separate statuses:

- helper installed
- kernel jail active
- strict binary gate active for Railway
- destination IP blocks active

The Railway control area should expose:

- add/register gate
- install shim
- uninstall shim
- start proxy as `keyring-proxy`
- stop proxy
- refresh destination IP blocks
- block or unblock direct access
- set proxy access to approval, allow, or deny

The dashboard should be explicit when the system is only proxy-enforced.

## Proxy Behavior

The existing CONNECT proxy remains credential-blind.

Before opening a tunnel, it checks:

- task active
- grant valid
- host in scope
- CLI access rule
- proxy access state
- human approval if required

The proxy must run as `keyring-proxy` when destination IP blocks are active, because `pf` permits only that user to reach gated IPs directly.

## Error Handling

Failures should be explicit and fail closed for guarded operations:

- helper missing: `helper_not_installed`
- `pf` unsupported or not biting: `kernel_enforcement_unavailable`
- proxy down while shimmed CLI is used: CLI fails instead of falling back direct
- real binary missing during uninstall: report `real_binary_missing` and do not delete the shim
- destination host resolves to no IPs: show degraded destination blocking for that host
- stale IPs: refresh on demand and periodically
- permission failure on moved binary: report repair instructions

## Security Boundaries

KEYRING never stores provider credentials centrally. For a gated run, the helper copies configured provider files into a temporary HOME owned by `keyring-jail` and deletes that HOME when the command exits. If successful CLI runs modify auth-bearing config, sync-back must be conservative and must not overwrite real credentials with an authless temporary file.

The helper must validate CLI names, binary paths, ports, users, and config paths. It should only mutate KEYRING-owned system locations and the explicitly selected CLI binary path.

State integrity remains a known follow-up risk. If shared state is writable by untrusted local processes, access rules and approvals can be tampered with. The strict gating implementation should avoid making this worse and should leave room for a later signed or helper-owned state store.

## Testing

Unit tests:

- gate state creation, install metadata, uninstall metadata
- access rule transitions
- Railway host expansion includes `.railway.com` and `.railway.app`
- denied proxy state preflights before launching the real CLI
- helper command construction rejects invalid names and paths where testable

Scripted non-mutating checks:

- `keyring jail verify` explains whether `pf` UID filtering works
- `npm test` remains safe without root
- preflight reports missing helper, missing Railway binary, inactive proxy, and unsupported OS

Manual macOS verification:

- `sudo keyring install` installs helper and users
- `keyring jail up` loads rules and status reports active
- `keyring gate install --name railway` creates shim and preserves real binary
- `railway whoami` routes through KEYRING
- direct execution of `railway.keyring-real` fails for normal user
- `curl` to known Railway destinations is blocked except from `keyring-proxy`
- `keyring gate uninstall --name railway` restores the binary
- `keyring uninstall` removes helper, rules, users, and shims

## Acceptance Criteria

- Normal native Railway CLI calls are intercepted by the KEYRING shim.
- The real Railway binary cannot be directly executed by the normal user after shim install.
- Gated Railway runs execute as `keyring-jail`.
- `keyring-jail` can only egress through KEYRING's local proxy.
- Known Railway destination IPs are blocked for direct access except from `keyring-proxy`.
- The dashboard shows whether enforcement is proxy-only or kernel-backed.
- Unsupported machines fail with clear messaging and no partial silent enforcement claim.
- The existing proxy demo and tests keep working.
