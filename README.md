# Test coverage

[← Back to the repository](https://github.com/mailsvb/openkca)

**84.9%** of the statements are run by a test: 23,518 of 27,681.

- Measured on 2027-01-02 for commit [`c7ac8ba`](https://github.com/mailsvb/openkca/commit/c7ac8bac9bb817bb4db91603675ac574d163a93b).
- Change: ±0.0 points to the measurement before, +2.5 points to the first one on 2027-01-01.
- Line by line: download `coverage.html` under Artifacts of the [test run](https://github.com/mailsvb/openkca/actions/runs/53284456826). GitHub keeps it for 90 days.

The Test workflow writes this page after every change to `main`. [How it is measured](https://github.com/mailsvb/openkca/blob/main/docs/DEVELOPMENT.md#test-coverage)

### History

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#2a7f3f"}}}}%%
xychart-beta
  x-axis "Measurement" [1, 2, 3, 4]
  y-axis "Coverage in %" 81 --> 86
  line [82.4, 84.9, 84.9, 84.9]
```

| Date | Commit | Coverage | Change | Statements |
| --- | --- | ---: | ---: | ---: |
| 2027-01-02 | [`c7ac8ba`](https://github.com/mailsvb/openkca/commit/c7ac8bac9bb817bb4db91603675ac574d163a93b) | 84.9% | ±0.0 | 27,681 |
| 2027-01-01 | [`d5d2521`](https://github.com/mailsvb/openkca/commit/d5d25213b3a217023f2131852e8ae45ce702a919) | 84.9% | ±0.0 | 27,487 |
| 2027-01-01 | [`3cf062e`](https://github.com/mailsvb/openkca/commit/3cf062e5595d96803658ce028f7123f0f20b915a) | 84.9% | +2.5 | 27,518 |
| 2027-01-01 | [`9c1611b`](https://github.com/mailsvb/openkca/commit/9c1611bcb475aa58e01a3498b1a5c6c24a30898f) | 82.4% |  | 27,517 |

### Packages

| Package | Coverage | Not run | Statements |
| --- | ---: | ---: | ---: |
| [cmd/openkca](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/cmd/openkca) | 98.0% | 14 | 731 |
| [internal/acme](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/acme) | 94.0% | 51 | 858 |
| [internal/acmeserver](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/acmeserver) | 86.1% | 154 | 1,112 |
| [internal/approval](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/approval) | 93.7% | 1 | 16 |
| [internal/audit](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/audit) | 89.9% | 44 | 438 |
| [internal/auth](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/auth) | 94.3% | 38 | 672 |
| [internal/background](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/background) | 90.9% | 24 | 264 |
| [internal/cadir](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/cadir) | 83.3% | 1 | 6 |
| [internal/codec](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/codec) | 79.4% | 464 | 2,261 |
| [internal/config](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/config) | 90.8% | 56 | 611 |
| [internal/connector](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/connector) | 75.6% | 9 | 37 |
| [internal/db](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/db) | 81.4% | 330 | 1,782 |
| [internal/dbsc](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/dbsc) | 94.0% | 5 | 84 |
| [internal/desktop](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/desktop) | 84.4% | 14 | 90 |
| [internal/est](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/est) | 100.0% | 0 | 19 |
| [internal/estserver](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/estserver) | 82.7% | 41 | 238 |
| [internal/i18n](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/i18n) | 80.3% | 13 | 66 |
| [internal/index](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/index) | 92.1% | 3 | 38 |
| [internal/inspect](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/inspect) | 91.1% | 15 | 170 |
| [internal/issuance](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/issuance) | 90.8% | 40 | 436 |
| [internal/ocsp](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/ocsp) | 84.5% | 19 | 123 |
| [internal/ocspserver](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/ocspserver) | 89.6% | 15 | 145 |
| [internal/pkcs12](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/pkcs12) | 84.9% | 78 | 518 |
| [internal/pki](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/pki) | 80.0% | 583 | 2,915 |
| [internal/publish](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/publish) | 75.5% | 12 | 49 |
| [internal/pubserve](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/pubserve) | 86.1% | 13 | 94 |
| [internal/session](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/session) | 100.0% | 0 | 146 |
| [internal/store](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/store) | 82.6% | 670 | 3,869 |
| [internal/tlscert](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/tlscert) | 94.2% | 18 | 313 |
| [internal/tmpl](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/tmpl) | 67.0% | 57 | 173 |
| [internal/vault](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/vault) | 92.0% | 16 | 200 |
| [internal/web](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/web) | 85.3% | 1,289 | 8,809 |
| [internal/xcaimport](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/xcaimport) | 79.3% | 75 | 363 |
| [internal/xdbpass](https://github.com/mailsvb/openkca/tree/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/xdbpass) | 97.1% | 1 | 35 |

### Files with the most statements no test runs

| File | Coverage | Not run | Statements |
| --- | ---: | ---: | ---: |
| [internal/codec/pgp.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/codec/pgp.go) | 78.2% | 177 | 813 |
| [internal/codec/probe.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/codec/probe.go) | 76.7% | 106 | 455 |
| [internal/pki/conf.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/pki/conf.go) | 67.0% | 102 | 310 |
| [internal/store/methods.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/store/methods.go) | 79.1% | 92 | 441 |
| [internal/db/insert.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/db/insert.go) | 75.3% | 84 | 341 |
| [internal/web/connectors.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/web/connectors.go) | 85.4% | 84 | 577 |
| [internal/web/inspect.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/web/inspect.go) | 79.2% | 78 | 376 |
| [internal/xcaimport/xcaimport.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/xcaimport/xcaimport.go) | 79.3% | 75 | 363 |
| [internal/web/account.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/web/account.go) | 79.3% | 74 | 358 |
| [internal/web/editor.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/web/editor.go) | 85.5% | 74 | 512 |
| [internal/web/server.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/web/server.go) | 89.3% | 73 | 685 |
| [internal/pki/keyenc.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/pki/keyenc.go) | 77.8% | 72 | 325 |
| [internal/store/ops.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/store/ops.go) | 79.8% | 72 | 358 |
| [internal/web/actions.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/web/actions.go) | 67.2% | 72 | 220 |
| [internal/web/ca.go](https://github.com/mailsvb/openkca/blob/c7ac8bac9bb817bb4db91603675ac574d163a93b/internal/web/ca.go) | 74.0% | 66 | 254 |

