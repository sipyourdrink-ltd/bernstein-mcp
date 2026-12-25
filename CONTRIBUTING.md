# Contributing to Bernstein MCP

Start with a small synthetic receipt or a documentation correction. Check existing issues and pull requests, and coordinate before taking on work that already has a contributor.

## Local checks

From the repository root, use Node.js 22 to match the [test workflow](.github/workflows/test.yml):

```sh
npm ci
npm run typecheck
npm test
```

The scripts are defined in [package.json](package.json). The test command includes the source guards and Vitest checks. The CI workflow also performs the package audit. For a CLI packaging change, use the declared `npm run build:cli` script and inspect the generated package separately from the private Worker package.

Use fictional data and disposable directories. Preserve the documented read-only, stateless behavior and the source no-fetch guard. Verification of a receipt's internal consistency does not establish the truth of its contents or trust in an unpinned signer.

## Describe the change

In a pull request, state the affected surface: Worker protocol, receipt checking, CLI, documentation or deployment instructions. Explain the expected behavior, checks you ran and remaining limits. A local unit test is not a successful native-client installation or hosted MCP call; name the client/version only when you actually exercised it.

Keep deployment and package publication separate from a source contribution; follow [DEPLOY.md](DEPLOY.md) for the existing release path. Preserve [LICENSE](LICENSE) and third-party notices. Do not attach real receipts, prompts, keys, identity material or unedited logs to public reports; use [SECURITY.md](SECURITY.md) for a sensitive issue.

Keep review comments about the behavior and evidence. Be respectful and do not quote private conversations.
