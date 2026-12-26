# CodeClarity GitHub Action

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://github.com/CodeClarityCE/identity/blob/main/logo/vectorized/logo_name_white.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://github.com/CodeClarityCE/identity/blob/main/logo/vectorized/logo_name_black.svg">
  <img alt="codeclarity-logo" src="https://github.com/CodeClarityCE/identity/blob/main/logo/vectorized/logo_name_black.svg">
</picture>

Secure your software empower your team.

[![License](https://img.shields.io/github/license/codeclarityce/codeclarity-action)](LICENSE)
[![Website](https://img.shields.io/badge/Website-Visit-blue)](https://www.codeclarity.io)
[![GitHub Super-Linter](https://github.com/actions/typescript-action/actions/workflows/linter.yml/badge.svg)](https://github.com/super-linter/super-linter)
![CI](https://github.com/actions/typescript-action/actions/workflows/ci.yml/badge.svg)
[![Check dist/](https://github.com/actions/typescript-action/actions/workflows/check-dist.yml/badge.svg)](https://github.com/actions/typescript-action/actions/workflows/check-dist.yml)
[![CodeQL](https://github.com/actions/typescript-action/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/actions/typescript-action/actions/workflows/codeql-analysis.yml)
[![Coverage](./badges/coverage.svg)](./badges/coverage.svg)

CodeClarity is an open-source alternative to Snyk, Checkmarx, and Black Duck,
offering fast source code analysis to identify dependencies, licenses, and
vulnerabilities instantly.

It runs fully on-premises, giving you full control over your code.

Integrate CodeClarity into your CI/CD (e.g., GitHub Actions, Bash) to block
vulnerable code automatically.

Create custom analysis pipelines by linking plugins. Currently, there are three
in-house plugins (SBOM builder, vulnerability finder, license finder) and one
external (CodeQL), with more coming soon.

![CodeClarity! Secure your software empower your team!](https://github.com/CodeClarityCE/identity/blob/main/illustration/rasterized/demo_illu.png)

<details open="open">
<summary>Table of Contents</summary>

- [CodeClarity GitHub Action](#codeclarity-github-action)
  - [Overview](#overview)
  - [Usage](#usage)
  - [Upgrading from v0](#upgrading-from-v0)
  - [Development](#development)

</details>

## Overview

The action analyzes a branch of a project on your CodeClarity instance, waits
for the analysis to end, and fails the job if it finds vulnerabilities of the
severities you choose or known malicious packages. By default it also fails if
the analysis skipped folders, because its results are then incomplete.

Exceptions apply a few seconds after an analysis ends, so the action waits for
them before it reads the results. If they do not apply within a minute, it warns
that excepted vulnerabilities may still be counted and goes on. With an older
instance that does not report this, it waits 15 seconds instead.

## Usage

1. Import the repository in the CodeClarity web app once. The action cannot do
   it, because the GitHub integration belongs to a user.
1. As an organization admin, create an Organization token of scope `analyze` on
   the organization's tokens page.
1. In the GitHub repository, store the token as the secret `CODECLARITY_TOKEN`,
   and the instance and organization as the variables `CODECLARITY_URL` and
   `CODECLARITY_ORG`.

```yaml
- uses: CodeClarityCE/codeclarity-action@<version>
  env:
    CODECLARITY_URL: ${{ vars.CODECLARITY_URL }}
    CODECLARITY_ORG: ${{ vars.CODECLARITY_ORG }}
    CODECLARITY_TOKEN: ${{ secrets.CODECLARITY_TOKEN }}
  with:
    branch: ${{ github.head_ref || github.ref_name }}
    serverUrl: ${{ github.server_url }}
    projectName: ${{ github.repository }}
    analyzerName: Default Analyzer
    failOnMedium: false
    failOnLow: false
    failOnInfo: false
```

Every `failOn` input is `true` unless you set it. `failOnInfo` covers
vulnerabilities of severity none and those without a score.

`failOnMalicious` covers packages known to be malicious, which the severities do
not count. The log names each one, also when the input is `false`. Exceptions do
not apply to malicious packages: `failOnMalicious: false` is the only way to
accept one, and it accepts all of them.

The analyzer needs the vulnerability finder: without its results, or if they
cannot be read, the job fails whatever the inputs say.

An analyzer that includes CodeQL needs `codeqlLanguage`, the language CodeQL
analyzes, such as `javascript-typescript`. Without it the job fails before it
starts an analysis.

| Variable            | Value                                                             |
| ------------------- | ----------------------------------------------------------------- |
| `CODECLARITY_URL`   | The instance's API, such as `https://codeclarity.example.com/api` |
| `CODECLARITY_ORG`   | The organization's ID                                             |
| `CODECLARITY_TOKEN` | The Organization token                                            |

These are the variables the `codeclarity` CLI reads. For an instance with a
private CA, point `NODE_EXTRA_CA_CERTS` at the CA certificate.

### Skipped folders

An analysis can skip folders, such as one with a `package.json` but no lockfile.
Vulnerabilities there are not found, so a run that skipped a folder **fails by
default**: it fails when any `failOn` input is `true`, and all of them are
unless you set them. With every `failOn` input `false`, it only warns.

The job still reports what it found and sets the outputs. The log lists the
first 20 skipped folders with the reason for each. To pass, fix the folders, or
set `allowSkippedFolders: true` to accept incomplete results: skipped folders
then only warn, and the `failOn` inputs still apply to what was found.

Instances older than this report do not say which folders were skipped, so
nothing changes with them.

### Job summary

Once the analysis has ended, the action writes a summary on the page of the
workflow run, also when the findings fail the job: the vulnerability counts of
each workspace, the known malicious packages and the skipped folders. Tables and
lists stop at 50 rows. Anyone who can see the run can read it, as they can the
log.

### Outputs

| Output              | Value                                                                                                                              |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `vulnerabilities`   | The vulnerability counts as JSON: `data` with the totals, and `workspaces` with the five severity counts of each workspace         |
| `maliciousPackages` | A JSON list with the `AdvisoryId`, `AffectedDependency`, `AffectedVersion` and `DirectDependency` of each advisory; `[]` when none |

With one workspace, `data` holds all the stats the API gives. With several, it
holds the sum of every count (`number_of_*` and `graded_number_of_*`, also those
ending in `_diff`), without the means, the maximums and the counts of hidden and
excepted vulnerabilities.

If a workspace cannot be read, the job fails and the log says so. Each output
then holds only what the other workspaces gave, and is not set if that is
nothing.

Package names come from outside your repository. Pass the outputs to a script
through `env`, not with `${{ }}` inside `run`.

### Limits

- A branch name can have at most 25 characters, because the API stores no more.
- GitHub gives no secrets to pull requests from forks, so the action fails
  there. Skip it for them, and do not switch to `pull_request_target`.
- The severities are counted in every workspace, such as a nested project with
  its own lockfile, and added up: a vulnerability found in two workspaces counts
  twice. The log gives each workspace's counts when there are several.
- If several members imported the repository, the action uses the oldest
  project.

## Upgrading from v0

- Replace `EMAIL`, `PASSWORD` and `DOMAIN` with the three variables above.
  Current CodeClarity versions no longer accept an email and password here.
- Import the repository in the web app if it is not a project yet: the action no
  longer imports it.
- `failOnInfo` now works, and is `true` unless you set it. It had no effect
  before, so a passing job can start to fail.
- `failOnMalicious` is new, and is `true` unless you set it. A job that passed
  with a known malicious package now fails.
- A job now fails when the analysis skipped folders, unless every `failOn` input
  is `false` or `allowSkippedFolders` is `true`. See
  [Skipped folders](#skipped-folders).
- The `failOn` inputs accept only `true` or `false`. Any other value is an
  error; it used to mean `false`.
- The `vulnerabilities` output no longer has a `status_code`, and with several
  workspaces `data` holds only counts. See [Outputs](#outputs).

## Development

```sh
npm ci
npm run ci-test   # the tests stub the API, so they need no instance
npm run package   # rebuilds dist/, which is committed
```
