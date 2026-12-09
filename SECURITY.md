# Security policy

## Report a vulnerability

Do not open a public issue for a security problem.

Use [GitHub private vulnerability reporting](https://github.com/lludlow/netbird-pia-exit/security/advisories/new). Give this data:

- The version or commit that you use.
- A description of the problem and its effect.
- The steps to reproduce the problem.

You will get a reply in approximately 7 days.

## Scope

These problems are in scope:

- Traffic from an exit node that goes out without the PIA tunnel (a leak around the kill switch).
- Connections from the PIA side into the instance or into the NetBird network.
- Errors in the TLS verification of the PIA key API.
- Disclosure of credentials or keys.

Problems in PIA or in NetBird are not in scope. Report them to these projects.

## Supported versions

Only the latest release gets security fixes.
