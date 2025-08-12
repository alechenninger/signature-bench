# signature-bench

Measure the overhead of signing a JWT vs constructing an unsigned token using `github.com/golang-jwt/jwt/v5`.

### What this measures

- Unsigned token construction: base64url(headerNone).base64url(payload)
- Signed token construction: HS256, RS256, ES256
- “NewTokenEachTime” vs “ReusedToken” (reusing the same `jwt.Token` instance)

Benchmarks use `testing.B` with `ReportAllocs`, fixed claims, and pre-generated keys

## Run

- Native:

```bash
go test -bench=. -benchmem -benchtime=3s ./...
```

- Constrained CPU with Podman (ARM64, 0.5 CPUs):

```bash
podman run --rm --platform linux/arm64 \
  -v "$PWD":/work -w /work --cpus=0.5 docker.io/library/golang:1.22 \
  go test -bench=. -benchmem -benchtime=5s ./...
```

For stability when comparing, consider `-benchtime=5s -count=5` and `GOMAXPROCS=1`.

## Results

Below are the captured runs. Values are taken directly from the benchmark outputs.

### Apple M1 Pro (native)

From `resultsm1.txt`:

- goos: darwin, goarch: arm64, cpu: Apple M1 Pro

| Benchmark                    |   ns/op |  B/op | allocs/op |
| ---------------------------- | ------: | ----: | --------: |
| Unsigned_ManualHeaderPayload |   290.6 |   992 |         5 |
| HS256_NewTokenEachTime       |    3868 |  4131 |        62 |
| HS256_ReusedToken            |    3739 |  3779 |        59 |
| RS256_NewTokenEachTime       |  991470 |  5198 |        59 |
| RS256_ReusedToken            | 1102167 |  4845 |        56 |
| ES256_NewTokenEachTime       |   30754 | 10498 |       129 |
| ES256_ReusedToken            |   30395 | 10146 |       126 |

Absolute overhead vs unsigned (Unsigned ≈ 290.6 ns/op):

| Benchmark              | overhead (ns/op) |   approx |
| ---------------------- | ---------------: | -------: |
| HS256_NewTokenEachTime |           3577.4 |  3.58 µs |
| HS256_ReusedToken      |           3448.4 |  3.45 µs |
| RS256_NewTokenEachTime |         991179.4 | 0.991 ms |
| RS256_ReusedToken      |        1101876.4 | 1.102 ms |
| ES256_NewTokenEachTime |          30463.4 | 30.46 µs |
| ES256_ReusedToken      |          30104.4 | 30.10 µs |

Relative to unsigned (≈290.6 ns/op):

- HS256: ~12.9–13.3×
- ES256: ~104.6–105.8×
- RS256: ~3412–3791×

#### Verification results (native, benchtime=5s)

From `resultsm1_with_verify.txt`:

- Parse + verify

| Benchmark         | ns/op | B/op | allocs/op |
| ----------------- | ----: | ---: | --------: |
| ParseVerify_HS256 |  5022 | 4560 |        87 |
| ParseVerify_RS256 | 34240 | 5784 |        91 |
| ParseVerify_ES256 | 63423 | 5432 |       106 |

- Verify only (isolated crypto)

| Benchmark        | ns/op | B/op | allocs/op |
| ---------------- | ----: | ---: | --------: |
| VerifyOnly_HS256 | 508.1 |  832 |         7 |
| VerifyOnly_RS256 | 29129 | 1856 |        12 |
| VerifyOnly_ES256 | 58058 | 1696 |        27 |

### Podman (Linux/ARM64, CPU limit 0.5)

From `resultsm1containercpu0.5.txt` (containerized with `--cpus=0.5`):

- goos: linux, goarch: arm64

| Benchmark                    |   ns/op | B/op | allocs/op |
| ---------------------------- | ------: | ---: | --------: |
| Unsigned_ManualHeaderPayload |   808.6 |  992 |         5 |
| HS256_NewTokenEachTime       |    9708 | 4130 |        62 |
| HS256_ReusedToken            |    9330 | 3778 |        59 |
| RS256_NewTokenEachTime       | 1940326 | 5579 |        62 |
| RS256_ReusedToken            | 1901870 | 5228 |        59 |
| ES256_NewTokenEachTime       |   52532 | 6596 |        95 |
| ES256_ReusedToken            |   52798 | 6243 |        92 |

Absolute overhead vs unsigned (Unsigned ≈ 808.6 ns/op):

| Benchmark              | overhead (ns/op) |   approx |
| ---------------------- | ---------------: | -------: |
| HS256_NewTokenEachTime |           8899.4 |  8.90 µs |
| HS256_ReusedToken      |           8521.4 |  8.52 µs |
| RS256_NewTokenEachTime |        1939517.4 | 1.940 ms |
| RS256_ReusedToken      |        1901061.4 | 1.901 ms |
| ES256_NewTokenEachTime |          51723.4 | 51.72 µs |
| ES256_ReusedToken      |          51989.4 | 51.99 µs |

Relative to unsigned (≈808.6 ns/op):

- HS256: ~11.5–12.0×
- ES256: ~65.0–65.3×
- RS256: ~2353–2400×

#### Verification results (container 0.5 CPU, benchtime=5s)

From `resultsm1containercpu0.5_with_verify.txt`:

- Parse + verify

| Benchmark         |  ns/op | B/op | allocs/op |
| ----------------- | -----: | ---: | --------: |
| ParseVerify_HS256 |  11518 | 4521 |        85 |
| ParseVerify_RS256 |  71297 | 5217 |        86 |
| ParseVerify_ES256 | 131415 | 5249 |       102 |

- Verify only (isolated crypto)

| Benchmark        |  ns/op | B/op | allocs/op |
| ---------------- | -----: | ---: | --------: |
| VerifyOnly_HS256 |   1195 |  832 |         7 |
| VerifyOnly_RS256 |  59596 | 1328 |         9 |
| VerifyOnly_ES256 | 119989 | 1552 |        25 |

## Takeaways

- The absolute per-token overhead of signing (vs header.payload only) is approximately:
  - Native: HS256 ≈ 3.5 µs, ES256 ≈ 30 µs, RS256 ≈ 1.0–1.1 ms
  - Container 0.5 CPU: HS256 ≈ 8.5–8.9 µs, ES256 ≈ 52 µs, RS256 ≈ 1.9–1.94 ms
- Verification cost (parse+verify) roughly: native HS256 ≈ 5 µs, RS256 ≈ 34 µs, ES256 ≈ 63 µs; container 0.5 CPU roughly doubles to triples those.
- Verify-only (crypto core) is much cheaper than parse+verify, showing overhead of parsing/base64/JSON in the full path.
- Reusing a `jwt.Token` yields negligible differences; signing recomputes.
- Constraining CPU increases absolute times but preserves the relative ordering and rough multipliers.

## Notes

- Library: `github.com/golang-jwt/jwt/v5`
- Claims are fixed for apples-to-apples comparisons; vary payload size separately if you want size-scaling data.
- Security guidance: Prefer asymmetric (ES256/RS256 or PS256) when verifiers are untrusted; HS256 is fine within a single trust boundary with strong secrets and rotation.
