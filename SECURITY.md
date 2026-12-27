# Security Policy

## Supported versions

Only the current `main` branch gets security fixes. Please update before
reporting, in case the problem is already fixed.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a security
problem.**

Report it privately through GitHub instead:
[Report a vulnerability](https://github.com/daygle/daygle-server-manager/security/advisories/new).
Only the maintainer and the people added to the report can see it.

Please include:

- What an attacker could do, and what access they would need first
- The version or commit you tested
- Steps to reproduce it, or a small proof of concept
- How it is deployed (directly reachable, or behind a reverse proxy)

Leave out real passwords, keys, tokens and personal data.

This is a small project, so there is no guaranteed response time. Please allow
time for a fix before sharing details publicly.

## Scope

This app holds SSH keys and runs commands on other servers, so reports about sign-in,
user roles, stored credentials, SSH keys and scheduled updates matter most.
