# introspection-check

Loose OAuth introspection responses can cause a resource server to trust an invalid or misdirected token.

![Checks](https://github.com/bde-labs/introspection-check/actions/workflows/checks.yml/badge.svg) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

Run directly with `uvx --from git+https://github.com/bde-labs/introspection-check introspection-check`, or install with `pipx install git+https://github.com/bde-labs/introspection-check`. From a checkout, use `python3 -B -m introspection_check`.

```sh
python3 -B -m introspection_check --now 1419353238 --skew 60 --resource-id https://protected.example.net/resource samples/active-7662.txt
```

```text
note unknown extension_field
note cache a cached active true must not outlive exp
verdict: accept
```

```sh
python3 -B -m introspection_check --now 1700000050 --skew 60 samples/inactive.txt
```

```text
error inactive
verdict: reject
```

## What it checks

The tool reads one saved HTTP response and checks its status, headers, JSON members, times, scopes, audience, and optional JWT envelope. It prints findings and an accept, reject, or ask verdict. Use `--json` for a JSON report and `--request` to validate a saved request body.

## Scope and non-goals

The tool works offline and does not check the signature. `--resource-id` is optional; without it the report notes that the resource was not checked. The default skew is 60 seconds. It does not perform live HTTP, token revocation, or key validation.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` from the project directory.
