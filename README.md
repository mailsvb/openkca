# Test coverage

[← Back to the repository](https://github.com/mailsvb/openkca)

**84.9%** of the statements are run by a test: 23,370 of 27,518.

- Measured on 2027-01-01 for commit [`3cf062e`](https://github.com/mailsvb/openkca/commit/3cf062e5595d96803658ce028f7123f0f20b915a).
- Change: +2.5 points to the measurement before, +2.5 points to the first one on 2027-01-01.
- Line by line: download `coverage.html` under Artifacts of the [test run](https://github.com/mailsvb/openkca/actions/runs/53193903508). GitHub keeps it for 90 days.

The Test workflow writes this page after every change to `main`. [How it is measured](https://github.com/mailsvb/openkca/blob/main/docs/DEVELOPMENT.md#test-coverage)

### History

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2a7f3f"}}}}%%
xychart-beta
  x-axis "Measurement" [1, 2]
  y-axis "Coverage in %" 81 --> 86
  line [82.4, 84.9]
```

| Date | Commit | Coverage | Change | Statements |
| --- | --- | ---: | ---: | ---: |
| 2027-01-01 | [`3cf062e`](https://github.com/mailsvb/openkca/commit/3cf062e5595d96803658ce028f7123f0f20b915a) | 84.9% | +2.5 | 27,518 |
| 2027-01-01 | [`9c1611b`](https://github.com/mailsvb/openkca/commit/9c1611bcb475aa58e01a3498b1a5c6c24a30898f) | 82.4% |  | 27,517 |

### Packages

| Package | Coverage | Not run | Statements |
| --- | ---: | ---: | ---: |
| [cmd/openkca](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/cmd/openkca) | 97.7% | 17 | 759 |
| [internal/acme](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/acme) | 94.0% | 51 | 858 |
| [internal/acmeserver](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/acmeserver) | 86.1% | 154 | 1,112 |
| [internal/approval](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/approval) | 93.7% | 1 | 16 |
| [internal/audit](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/audit) | 89.9% | 44 | 438 |
| [internal/auth](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/auth) | 94.4% | 37 | 666 |
| [internal/background](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/background) | 90.1% | 26 | 264 |
| [internal/cadir](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/cadir) | 83.3% | 1 | 6 |
| [internal/codec](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/codec) | 79.4% | 464 | 2,261 |
| [internal/config](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/config) | 90.7% | 57 | 614 |
| [internal/connector](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/connector) | 75.6% | 9 | 37 |
| [internal/db](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/db) | 81.5% | 328 | 1,782 |
| [internal/dbsc](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/dbsc) | 94.0% | 5 | 84 |
| [internal/est](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/est) | 100.0% | 0 | 19 |
| [internal/estserver](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/estserver) | 82.7% | 41 | 238 |
| [internal/i18n](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/i18n) | 79.6% | 13 | 64 |
| [internal/index](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/index) | 92.1% | 3 | 38 |
| [internal/inspect](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/inspect) | 91.1% | 15 | 170 |
| [internal/issuance](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/issuance) | 90.8% | 40 | 436 |
| [internal/ocsp](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/ocsp) | 84.5% | 19 | 123 |
| [internal/ocspserver](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/ocspserver) | 89.6% | 15 | 145 |
| [internal/pkcs12](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/pkcs12) | 84.9% | 78 | 518 |
| [internal/pki](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/pki) | 80.0% | 582 | 2,915 |
| [internal/publish](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/publish) | 75.5% | 12 | 49 |
| [internal/pubserve](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/pubserve) | 86.1% | 13 | 94 |
| [internal/session](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/session) | 100.0% | 0 | 144 |
| [internal/store](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/store) | 82.7% | 669 | 3,868 |
| [internal/tlscert](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/tlscert) | 94.2% | 18 | 313 |
| [internal/tmpl](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/tmpl) | 67.0% | 57 | 173 |
| [internal/vault](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/vault) | 92.0% | 16 | 200 |
| [internal/web](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/web) | 85.2% | 1,287 | 8,716 |
| [internal/xcaimport](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/xcaimport) | 79.3% | 75 | 363 |
| [internal/xdbpass](https://github.com/mailsvb/openkca/tree/3cf062e5595d96803658ce028f7123f0f20b915a/internal/xdbpass) | 97.1% | 1 | 35 |

### Files with the most statements no test runs

| File | Coverage | Not run | Statements |
| --- | ---: | ---: | ---: |
| [internal/codec/pgp.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/codec/pgp.go) | 78.2% | 177 | 813 |
| [internal/codec/probe.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/codec/probe.go) | 76.7% | 106 | 455 |
| [internal/pki/conf.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/pki/conf.go) | 67.0% | 102 | 310 |
| [internal/store/methods.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/store/methods.go) | 79.1% | 92 | 441 |
| [internal/db/insert.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/db/insert.go) | 75.3% | 84 | 341 |
| [internal/web/connectors.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/web/connectors.go) | 85.4% | 84 | 577 |
| [internal/web/inspect.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/web/inspect.go) | 79.2% | 78 | 376 |
| [internal/xcaimport/xcaimport.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/xcaimport/xcaimport.go) | 79.3% | 75 | 363 |
| [internal/web/account.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/web/account.go) | 79.3% | 74 | 358 |
| [internal/web/editor.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/web/editor.go) | 85.5% | 74 | 512 |
| [internal/web/server.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/web/server.go) | 89.2% | 73 | 676 |
| [internal/pki/keyenc.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/pki/keyenc.go) | 77.8% | 72 | 325 |
| [internal/store/ops.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/store/ops.go) | 79.8% | 72 | 358 |
| [internal/web/actions.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/web/actions.go) | 67.2% | 72 | 220 |
| [internal/web/ca.go](https://github.com/mailsvb/openkca/blob/3cf062e5595d96803658ce028f7123f0f20b915a/internal/web/ca.go) | 74.0% | 66 | 254 |

