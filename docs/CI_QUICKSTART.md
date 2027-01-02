# Inventory cryptography in a GitHub Actions release build

Start by collecting a CycloneDX CBOM and a SARIF policy report for the same
compiled binary or container archive you distribute.

## Try the workflow on a real executable

Copy [the complete workflow](../examples/github-actions/crypto-inventory.yml) to
`.github/workflows/crypto-inventory.yml` in your repository. Once it is on the
default branch, open **Actions → Release cryptography inventory → Run workflow**.
The example scans the Ubuntu runner's OpenSSL executable. Download the
`release-crypto-inventory` artifact from the run summary to review `release.cbom.json`
and `release.sarif`. The [OpenSSL walkthrough](DEMO.md) explains how to verify a
finding against the original binary.

## Scan what you ship

Add the scan and upload steps after the build in your existing release job.
Set `target` to the path you publish, such as `dist/my-app`, `dist/my-app.exe`,
or `dist/release-image.tar`. For a Docker image built earlier in the job, export
it to a local archive before scanning.

```sh
mkdir -p dist
docker save --output dist/release-image.tar my-app:release
```

For an OCI build, pass its local OCI archive to the same `target` input. Keep
the archive unextracted for CBOMx to report layer provenance. By default CBOMx
scans the effective filesystem of each selected image.

## Review before enabling gates

The example sets `strict`, `fail-on-broken`, and `fail-on-quantum-vulnerable` to
`'false'`. Scan results and policy findings are still recorded. Usage and I/O
errors still fail the step. Check scan coverage and inspect the evidence behind
the findings before making a release decision.

When you are ready, set `strict: 'true'` to require complete coverage
and enable the policy gates that match your project. `fail-on-broken: 'true'`
returns exit code `2` on a matching finding. A coverage gate returns `4`.
The upload step retains reports produced by a failed policy check so reviewers
can inspect them from the run summary.

Keep reports within the access controls for your repository and workflow. They
can include artifact paths, matched symbols, and certificate metadata. Review what
your reports contain before sharing them outside your team.

See [action.yml](../action.yml) for policy selection, waivers, and baseline inputs.
