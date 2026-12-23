# Security Policy

## Supported versions

DomainAtlas is currently an **experimental public preview** (v0.1.x, pre-1.0). There
are no long-term-support releases or guaranteed security update windows yet.
Security fixes are applied on a best-effort basis to the current main branch
and, where practical, the latest published release.

## Reporting a vulnerability in DomainAtlas

Do **not** open a public GitHub issue, discussion, or pull request for a
vulnerability in DomainAtlas itself. Use GitHub's private vulnerability reporting for
this repository:

- Open the repository **Security** tab and choose **Report a vulnerability**
  (direct link: <https://github.com/sudor-io/domainatlas/security/advisories/new>).

If that form is unavailable, contact the repository maintainers privately
through their GitHub organization (`sudor-io`) and request a private channel.

Please include:

- a clear summary and the affected version, commit, or release artifact;
- the component or file path affected;
- expected vs. actual behavior and security impact;
- minimal reproduction steps or a sanitized proof of concept;
- environment details (operating system, Rust version, configuration);
- any suggested mitigation or fix, if known.

Please do not include real customer data, live credentials, or destructive
payloads. Do not test against systems you do not own or lack permission to
test.

## What to expect

Maintainers will make a best-effort acknowledgment and triage assessment. This
is a volunteer/open-source project, so no fixed response deadline or bug bounty
is offered. Please allow time for investigation and a coordinated fix before
public disclosure. If you would like credit, indicate the name or handle to use
in the advisory.

## Scope

This policy covers vulnerabilities in the DomainAtlas codebase, configuration
handling, release artifacts, and documentation. It does not cover findings
produced when scanning third-party systems; those belong to the owners of
the affected systems under their own disclosure process.

## Safe and responsible testing

Only test DomainAtlas installations and repository resources that you own or are
explicitly authorized to test. Avoid privacy violations, service disruption,
data destruction, and persistence on systems you do not control. Good-faith
research conducted under this policy will be handled constructively by the
maintainers.
