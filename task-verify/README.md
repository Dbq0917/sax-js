# Report reconciliation acceptance

This directory reproduces the large XML report scenario from the task:

- `generate-fixture.cjs` builds a deterministic ~11.665 MiB XML file with
  364,202 parsed elements, 180,000 namespaced `t` records across three URI
  spaces, 60,000 records using two spellings of `urn:report:alpha`,
  1,200 undeclared `v:` nodes, and 3,000 CDATA sections containing
  47,444 characters.
- `../scripts/report-reconcile.cjs` streams the document through `sax` with
  `xmlns: true`, groups by `uri + local name`, concatenates text and CDATA,
  and writes compact JSONL rows plus an explicit unbound-prefix report.
- `acceptance.cjs` runs whole-file and 64 KiB chunked child processes, checks
  exact counts and byte-level entity round-trips, compares outputs across
  runs/chunk sizes, and records timing/RSS gates in `acceptance-result.json`.

Run:

```sh
npm run reconcile:fixture
npm run reconcile:acceptance
```

The functional regression is also part of the normal TAP suite in
`../test/reconciliation.js`.
