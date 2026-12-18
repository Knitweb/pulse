# Release signing

Tagged releases of this repository are signed with [sigstore](https://www.sigstore.dev/)/
[cosign](https://github.com/sigstore/cosign), using **keyless signing**: the signature is tied
to GitHub Actions' own OpenID Connect (OIDC) identity for the workflow run, not to a private key
held by anyone. The workflow is `.github/workflows/release.yml` (issue #483, part of #400, the
organisation security baseline).

There is no release history to point at yet: this repository has no tags and no GitHub Releases
at the time this document was written. The workflow and this doc are the minimal version needed
before the first tag is cut -- nothing here invents a packaging or versioning scheme beyond the
`version` already carried in `pyproject.toml`.

## Why keyless signing, not a stored key

- **No key to protect or rotate.** A long-lived signing key held in repository secrets is
  something to leak, rotate, and audit. Keyless signing has no such key: cosign requests a
  short-lived certificate from Sigstore's Fulcio CA, authenticated by the GitHub Actions OIDC
  token for that specific workflow run, and discards it once the run ends.
- **The proof is "this exact repository and workflow produced this artifact", not "whoever had
  the key did".** The certificate binds the signature to the repository, the workflow file path,
  and the git ref (the tag) that triggered the run -- visible to anyone who verifies it, with no
  private material to compare against.
- **Transparency log.** Every signature is recorded in Sigstore's public Rekor transparency log,
  so a signature can't be created quietly and later disowned.
- **No secret to provision in this repository.** The signing job only needs
  `permissions: id-token: write`; it reads no `secrets.*` value. `tests/test_release_workflow.py`
  checks that the workflow never references one.

## How a release is produced

On a push of a tag matching `v*.*.*`, `.github/workflows/release.yml`:

1. Checks that the tag (`vX.Y.Z`) matches the `version` in `pyproject.toml`.
2. Builds the sdist and wheel with `python -m build`.
3. Installs `cosign` and runs `cosign sign-blob --bundle <file>.sigstore.json <file>` for each
   built artifact, using the job's GitHub Actions OIDC token (no stored secret).
4. Creates the GitHub Release for that tag and attaches the built artifacts together with their
   `.sigstore.json` bundles (each bundle holds the signature, the short-lived signing certificate,
   and the Rekor inclusion proof).

## How to verify a signed release

Download a release artifact and its matching `<file>.sigstore.json` bundle from the GitHub
Release, then:

```sh
cosign verify-blob \
  --bundle knitweb-X.Y.Z.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/Knitweb/pulse/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  knitweb-X.Y.Z.tar.gz
```

Replace `X.Y.Z` with the actual released version in both the file name and the
`--certificate-identity` ref. `cosign` prints `Verified OK` once the signature, the certificate
chain to Sigstore's Fulcio root, and the Rekor transparency-log inclusion proof all check out.

- `--certificate-identity` is the GitHub Actions OIDC *subject*: the workflow file's path in
  **this** repository, at the exact git ref (the release tag) that triggered the run. It is
  case-sensitive and ref-sensitive -- it will not match a different repository, a fork, a branch
  run, or a different tag.
- `--certificate-oidc-issuer` is always `https://token.actions.githubusercontent.com` for any
  GitHub Actions-signed artifact; it identifies GitHub's OIDC provider, not this repository.
- To accept any tagged release from this repository without pinning an exact version (for
  example in a script that checks the latest release), use
  `--certificate-identity-regexp '^https://github\.com/Knitweb/pulse/\.github/workflows/release\.yml@refs/tags/v'`
  instead of `--certificate-identity`.

## Proving the signing mechanics without cutting a release

`.github/workflows/release.yml` also has a `dry-run` job, runnable via `workflow_dispatch` (or
automatically on a same-repository pull request that touches the workflow file). It signs a
throwaway string -- never a real artifact or tag -- with the same `cosign sign-blob` /
`verify-blob` call shape as the real release job, then prints the signing certificate's Subject
Alternative Name so the `--certificate-identity` value above can be confirmed against what GitHub
Actions OIDC actually issues. No tag or GitHub Release is created by this job.
