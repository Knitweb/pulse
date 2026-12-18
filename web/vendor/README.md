# web/vendor — third-party code served with the light node

Protocol rules stay in this repository; elliptic-curve arithmetic comes from a maintained,
audited library (#454, part of #400). Every file here is pinned by sha256 below, and
`tests/test_vendor_pins.py` (run in CI) fails when a file's hash differs or a file is not listed.
Do not edit a vendored file by hand: rebuild it with the recipe and update this README.

## noble-curves-secp256k1-2.5.1.js

secp256k1 ECDSA from [`@noble/curves`](https://github.com/paulmillr/noble-curves), with the parts of
[`@noble/hashes`](https://github.com/paulmillr/noble-hashes) it uses, bundled into one ES module
with no imports. `web/lightnode.js` uses it for point decoding and signature verification only;
DER notation, the r/s range checks and the high-s rule stay in `lightnode.js`.

| package | version | npm integrity | licence |
|---|---|---|---|
| `@noble/curves` | 2.5.1 | `sha512-1FShlPp+nntgIrpGmAShGLiF/hOJGFV7oP99Wckc1VQEXnt9NURZQqXwdAe9f/1lC3tbYs30ca3tiGI/Kg0wdQ==` | MIT |
| `@noble/hashes` | 2.5.1 | `sha512-mhnBGOEFngMqupzVZ3fN0kiDrb5SMM9mXnG3FE4FlUSR+wRlaUr1P5GGvTc7aaiZfW5ZtDwPMILuy7IyNpIE4g==` | MIT |
| `esbuild` (build only) | 0.28.2 | `sha512-HKVLS8dvII+xoKW9kmqxbRKrnWEXfJJr/FZhhJmiqIB0e053QNYFqOBouTMO/k5sID4MvCiUCvv8b9M4h32wIA==` | MIT |

MIT is compatible with this repository's Apache-2.0 licence; the full MIT notice is kept at the
top of the file. Both noble packages are published with npm provenance (`npm audit signatures`).

**Audit status.** `@noble/curves` was audited by Trail of Bits at 2.3.0 (Aug 2026, scope:
everything), by Cure53 at 1.6.0 (Sep 2024, not the secp256k1 module), by Kudelski Security at
1.2.0 (Sep 2023, the abstract Weierstrass modules) and by Trail of Bits at 0.7.3 (Feb 2023,
`weierstrass`, `modular`, `secp256k1`). 2.5.1 itself has not been audited separately; its changes
since 2.5.0 are in noble-hashes, OPRF and FROST, none of which is in this bundle. The single-file
`@noble/secp256k1` (3.3.0) was not chosen: its current major version has not been audited.

**Rebuild** (needs Node and npm; the output is byte-for-byte reproducible):

```sh
mkdir /tmp/noble && cd /tmp/noble && npm init -y >/dev/null
npm install --save-exact --ignore-scripts @noble/curves@2.5.1 @noble/hashes@2.5.1 esbuild@0.28.2
npm audit signatures
echo "export { secp256k1 } from '@noble/curves/secp256k1.js';" > entry.js
./node_modules/.bin/esbuild entry.js --bundle --format=esm --legal-comments=inline \
  --banner:js="/*! secp256k1 from @noble/curves 2.5.1 with @noble/hashes 2.5.1, bundled by esbuild 0.28.2.
Vendored for Knitweb. Do not edit: web/vendor/README.md has the build and the sha256.
Both packages carry this licence:

$(cat node_modules/@noble/curves/LICENSE)
*/" --outfile=noble-curves-secp256k1-2.5.1.js
shasum -a 256 noble-curves-secp256k1-2.5.1.js
```

## sha256

```
87a22c66cc7985d0bf61ca5bb0a02d654f7396e0d819d8aa99dcc4844dd93df0  noble-curves-secp256k1-2.5.1.js
```
