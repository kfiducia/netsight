# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue:
[Report a vulnerability](https://github.com/kfiducia/netsight/security/advisories/new) (GitHub private
vulnerability reporting). Include what you found, how to reproduce it, and which commit you tested.

Netsight is a personal project maintained on a best-effort basis. Expect an acknowledgement within a
week; a fix depends on the problem. Once it's fixed, the advisory is published with credit unless you'd
rather not be named.

## Supported versions

There are no releases yet: fixes land on `main`, which is kept deployable. If you run Netsight, track
`main` (see "Upgrading" in the README).

## Scope

In scope: anything in this repository, in particular the Investigator web app (`investigator/`), its
authentication (the trusted user header and `AUTH_PROXY_SECRET`), the ClickHouse users and grants, the
NetworkPolicies, and the ingest and flow workers.

Out of scope: your own auth proxy, Kubernetes cluster, router, and the third-party services Netsight can
talk to (cytr.io, an LLM API you configure). The README's "Security" section explains which parts of a
deployment Netsight relies on you to secure.
