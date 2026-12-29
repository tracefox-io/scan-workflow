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

## Add it to a project on gitlab.com

The same scan runs in GitLab CI. Your portal shows these lines with the address and the commit filled in. Add them
to `.gitlab-ci.yml`:

```yaml
include:
  - remote: https://raw.githubusercontent.com/tracefox-io/scan-workflow/COMMIT_SHA_FROM_TRACEFOX/gitlab/scan.yml
    inputs:
      portal-url: PORTAL_URL_FROM_TRACEFOX
      ref: COMMIT_SHA_FROM_TRACEFOX
```

It adds one job, `tracefox`, which runs on merge requests and on the default branch. Then, in the project's merge
request settings, switch on **Pipelines must succeed**.

- The job proves who it is with its own GitLab ID token. No API key or CI/CD variable is stored.
- It needs a runner that can start containers (Docker-in-Docker), which gitlab.com's own Linux runners can. On a
  runner that cannot, the job fails and says so.
- It runs in the `test` stage. If your pipeline has no such stage, add `stage: your-stage` to the inputs.
- Your default branch must be the main branch Tracefox has for the project.
- Only gitlab.com is supported. A GitLab server you run yourself is not.
- Merge requests from forks fail, because their pipelines run in the fork, which is not connected.

## Run it in AWS CodeBuild

The same scan runs in a CodeBuild build project. Your portal shows this buildspec with the address, the commit and
the repository's name filled in:

```yaml
version: 0.2
env:
  variables:
    TRACEFOX_PORTAL_URL: PORTAL_URL_FROM_TRACEFOX
    TRACEFOX_REF: COMMIT_SHA_FROM_TRACEFOX
    TRACEFOX_REPOSITORY: NAME_IN_THE_PORTAL
phases:
  build:
    commands:
      - curl -fsSL -o /tmp/tracefox-scan.sh https://raw.githubusercontent.com/tracefox-io/scan-workflow/COMMIT_SHA_FROM_TRACEFOX/codebuild/scan.sh
      - sh /tmp/tracefox-scan.sh
```

- The build proves which AWS account it ran in with a token AWS signs. No API key is stored. Switch that on once
  for the account with `aws iam enable-outbound-web-identity-federation`, and allow the build project's role
  `sts:GetWebIdentityToken` and `sts:TagGetWebIdentityToken`. The portal shows a policy that allows them for
  Tracefox alone.
- Switch on **privileged mode** in the build project's environment, so the build can start the scanners.
- Have the project build pull requests and your main branch. A build AWS does not tell the branch of, such as one
  CodePipeline starts, is scanned and judged but settles nothing, unless you add `TRACEFOX_BRANCH: main` to the
  variables of a project that only ever builds that branch.
- AWS proves the account. The repository's name, the commit and the branch are what the build says. So anybody who
  can run a build with that role can speak for the repository: keep the role to the build project.
- There is no link from a finding to its file, because the portal is not told where the code is kept.

Everything below is true of all three, except where it names a GitHub setting.

## What to expect

- **The first pull request fails with "not scanned".** That is deliberate: a commit nobody scanned is treated
  the same as a failing one, so switching the scanners off can never be the quickest way to a green check.
  Merge the workflow and the next run has something to judge.
- **A scanner that did not finish fails the check**, naming the tool. Re-run the job.
- **A Java project may be scanned twice.** Trivy fetches the files a `pom.xml` names from Maven Central, which sometimes
  refuses. The scan then runs again with Google's public mirror of it. If that does not answer either, the check fails and
  says so: wait 30 minutes and re-run the job.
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

If a Java project names a file that is on neither, such as a parent in your own private repository, some of its libraries
cannot be checked. The job's log names the files, and your portal and your report say that it happened. Only the fact is
sent to Tracefox, not the names.

The code rules cover C#, Go, Java, JavaScript, Python, Scala and TypeScript. If your repository also holds
code in another common language, your portal and your report name that language as not checked. Secrets and
library flaws are looked for whatever the language.

The code rules also skip folders named `test`, `tests`, `vendor`, `node_modules`, `build` and `dist`, and files
over 1 MB. Those are the scanner's own defaults. A `.semgrepignore` file in your repository replaces the folder
list with yours.

The code rules are not Semgrep's. Semgrep's own rules are licensed for a company's internal use and may not be
used in a service like this one, so Tracefox vendors rules from elsewhere under MIT and Apache 2.0, and may add its
own, in `rules/tracefox`. They travel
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
