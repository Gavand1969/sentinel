# Security Policy

## Supported versions

Sentinel is a small portfolio / educational project. Only the latest commit on
`main` is supported. There are no maintained release branches.

## Reporting a vulnerability

If you find a security issue in Sentinel itself — for example a way for a
remote party to reach the dashboard, an injection that bypasses the HTML
escaping in `static/js/app.js`, a path-traversal in the REST API, or a way for
a local unprivileged user to influence what Sentinel reports — please report
it privately rather than opening a public GitHub issue.

- Open a private [GitHub Security Advisory](https://github.com/Gavand1969/sentinel/security/advisories/new) on the repository, **or**
- Email the maintainer at the address listed on the GitHub profile.

Please include:

- A description of the issue and the impact.
- Steps to reproduce, or a minimal proof-of-concept.
- The commit hash you tested against.

We aim to acknowledge reports within a few days and to publish a fix or
mitigation within 30 days for confirmed issues. Coordinated disclosure is
appreciated; we will credit reporters who request it.

## Out of scope

The following are known properties of the tool and not vulnerabilities:

- The dashboard is unauthenticated when bound to `127.0.0.1` — this is by
  design and documented in the README. Exposing it on a public interface is
  not supported.
- False positives or false negatives in the heuristic detection. See the
  "Limitations and honest assessment" section of the README.
- Behaviour when running as `root`. Sentinel intentionally requests no
  special entitlements; if you grant it root, treat its findings as advisory
  and continue to use a real EDR for enforcement.

## Threat model

Sentinel is a *visibility* tool, not a *containment* tool. It assumes the
attacker is not already root on the host and has not compromised the Python
interpreter or its dependencies. It cannot defend against kernel-mode
rootkits, signed-binary living-off-the-land attacks, or anything that hides
from `psutil`.
