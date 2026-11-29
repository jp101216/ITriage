# Code signing policy

<!-- When SignPath Foundation signs releases, this page must open with its
attribution: "Free code signing provided by [SignPath.io](https://about.signpath.io/),
certificate by [SignPath Foundation](https://signpath.org/)." -->

**Status:** Windows releases are published unsigned for now, and the Release
workflow says so in each run. Signing will come through
[SignPath Foundation](https://signpath.org/) or Azure Artifact Signing,
whichever is set up first; this page describes how releases are signed once
it is. Until then, check a download against `SHA256SUMS.txt` and its
build-provenance attestation (below).

## What is signed

* **Windows:** the app (`itriage.exe`) and both installers
  (`itriage_X.Y.Z_x64_en-US.msi` and `itriage_X.Y.Z_x64-setup.exe`), on the
  [Releases](https://github.com/jp101216/ITriage/releases) page.
* They're built only by this repository's
  [Release workflow](.github/workflows/release.yml), on GitHub-hosted runners,
  from the commit the release is tagged at. SignPath verifies that origin
  before signing, and every signing request is approved by hand.
* Every release also has `SHA256SUMS.txt` and a GitHub build-provenance
  attestation for each file (see
  [Checking a download](README.md#checking-a-download)).

Not signed with this certificate: the Linux `.deb` (checksums and an
attestation only), builds from CI runs, and anything built outside the Release
workflow. [SignDrop Guard](guard/README.md) is a kernel driver: Windows only
loads drivers signed by Microsoft, so its lab builds are test-signed and it
isn't distributed as a release.

## Team roles

| Role | Members |
|---|---|
| Committers and reviewers | [Jessie Parker](https://github.com/jp101216) |
| Approvers | [Jessie Parker](https://github.com/jp101216) |

Changes from anyone outside the team are reviewed by a reviewer before they're
merged. Every member uses multi-factor authentication on GitHub and SignPath.

## Privacy policy

This program will not transfer any information to other networked systems
unless specifically requested by the user or the person installing or
operating it.

In practice:

* There's no telemetry, analytics, crash reporting or automatic update check.
  The interface loads nothing from the internet.
* Checks that test the network contact other systems **when someone runs
  them**. The **Network connectivity** check looks up the PC's public IP
  (`https://ifconfig.me/ip`, then `https://api.ipify.org`), times a lookup of
  `www.microsoft.com` and opens a TCP connection to `8.8.8.8:53`. A site
  profile changes or turns these off (`[network] public_probes = false`,
  `egress_url = ""`). Destination tests connect to whatever the technician
  enters.
* Updates (Windows Update, winget, apt and the like) talk to their own
  services when someone runs them.
* Addresses an organization configures are fetched when the check that needs
  them runs: the incident feed (`[status] url`, managed profiles only,
  HTTPS only) and the browser's Enterprise Mode site list, when Group Policy
  names one.
* `itriage --mcp` serves the read-only checks to an AI client the operator
  set up. What that client does with the results is up to it; host, account
  and domain names and addresses are pseudonymized by default
  (`[mcp] redact`).
* Run history and case bundles stay on the PC. A case bundle is a local ZIP
  file that someone chooses to send.

## Installing and removing

Both Windows installers register an uninstaller (**Settings → Apps →
Installed apps → ITriage → Uninstall**). Repairs that change the system are
fixed, built-in procedures. In the app, each one says what it will do on this
PC and asks before it runs. On the command line one runs only when named with
`--fix`, and `--what-if` previews it. Every attempt is written to an audit
log. See [One-click fixes](README.md#one-click-fixes).

## Reporting a problem

Report a signing concern or a suspected compromise of a release through
[GitHub's private vulnerability reporting](https://github.com/jp101216/ITriage/security/advisories/new),
or to SignPath Foundation at [signpath.org](https://signpath.org/).
