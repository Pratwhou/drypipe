# Contributing to drypipe

Thanks for helping make script inspection safer!

## Local Setup

Requires Node.js `>=22.6` (zero dependencies to install).

```bash
npm test
node ./bin/drypipe.ts --help
```

## Guidelines

- Keep **zero runtime dependencies** in both `docs/src/` and `bin/drypipe.ts`.
- Shared analyzer modules inside `docs/src/` must run identically in Node.js and the browser.
- Include unit tests in `test/drypipe.test.mjs` for every new detection rule or decoder.
