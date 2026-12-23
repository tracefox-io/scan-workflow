# Tracefox scan workflow

A reusable GitHub Actions workflow that scans each commit for committed secrets (Gitleaks) and known library
flaws (Trivy), sends the results to your Tracefox portal, and blocks a merge until Tracefox's verdict is a pass.

No API key is stored. The workflow proves who it is with the GitHub OIDC token of the run itself, and Tracefox
accepts it only for repositories you have connected.

## Add it to a repository

Your Tracefox contact gives you the portal address and the commit to pin. Save this as
`.github/workflows/tracefox-scan.yml`:

```yaml
name: Tracefox scan

on:
  pull_request:
  push:
    branches: [main]

permissions: {}

jobs:
  tracefox:
    uses: tracefox-io/scan-workflow/.github/workflows/scan.yml@COMMIT_SHA_FROM_TRACEFOX
    permissions:
      contents: read
      id-token: write
    with:
      portal-url: PORTAL_URL_FROM_TRACEFOX
```

Then, in the repository's branch protection or ruleset, make **`tracefox / gate`** a required check.

## What to expect

- **The first pull request fails with "not scanned".** That is deliberate: a commit nobody scanned is treated
  the same as a failing one, so switching the scanners off can never be the quickest way to a green check.
  Merge the workflow and the next run has something to judge.
- **A scanner that did not finish fails the check**, naming the tool. Re-run the job.
- **Pull requests from forks fail**, because GitHub gives them no OIDC token.
- **If Tracefox cannot be reached, the check fails.** It never passes on silence.
- The check's log shows rule ids and file paths for what is blocking. It never shows a secret's value: Gitleaks
  runs with redaction on, and the raw reports are deleted at the end of the job.
- **No line of your source code is sent to Tracefox.** What is sent for each finding is the rule, its rating, the
  file path and line number, and for a library its name and version.

## What it does not look at

Alongside the reports, the workflow lists which kinds of thing your repository holds, from the names of its
tracked files: application code and the languages it is in, Dockerfiles, infrastructure files and dependency
manifests. No file is opened, nothing is parsed and nothing is run.

Your portal uses that to say what the scan did not cover. This version checks for committed secrets, known
library flaws, Dockerfiles, infrastructure files and code. If your portal names one of those kinds, a scanner
did not finish, and your report says so rather than reading as clean.

The code rules cover C#, Go, Java, JavaScript, Python, Scala and TypeScript. If your repository also holds
code in another common language, your portal and your report name that language as not checked. Secrets and
library flaws are looked for whatever the language.

The code rules also skip folders named `test`, `tests`, `vendor`, `node_modules`, `build` and `dist`, and files
over 1 MB. Those are the scanner's own defaults. A `.semgrepignore` file in your repository replaces the folder
list with yours.

The code rules are not Semgrep's. Semgrep's own rules are licensed for a company's internal use and may not be
used in a service like this one, so Tracefox vendors rules from elsewhere under MIT and Apache 2.0. They travel
inside this repository at the commit you pinned, so the same commit always scans with the same rules, and the
engine runs with no network access at all.

## What it runs

Nothing from your repository is installed, built or executed. Three scanners read the files at the commit:

| Tool     | What it finds                                                                                             | Pinned to                                                                                                           |
| -------- | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Gitleaks | Secrets in current files                                                                                  | `ghcr.io/gitleaks/gitleaks` v8.30.1 by digest, no network, `--redact`                                               |
| Trivy    | Known flaws in libraries, and rules broken in Dockerfiles, Terraform, CloudFormation, Kubernetes and Helm | `ghcr.io/aquasecurity/trivy` 0.77.0 by digest, with the rules built into that image, vulnerability database fetched |
| Semgrep  | Flaws in your code: C#, Go, Java, JavaScript, Python, Scala and TypeScript                                | `semgrep/semgrep` 1.145.0 by digest, with rules Tracefox vendors, no network at all                                 |

A `.gitleaks.toml`, `.gitleaksignore`, `trivy.yaml`, `.trivyignore` or `.trivyignore.yaml` in your repository is
honoured. Changing one changes what the scan covered, so findings it hides are shown as "could not confirm"
rather than as fixed.
