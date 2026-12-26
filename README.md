# drypipe

**Before-you-run static Permission Receipt** for `curl | bash` installers, PowerShell `irm | iex` one-liners, `package.json` lifecycle scripts, and `docker run` flags.

- **Live Offline Web App:** https://pratwhou.github.io/drypipe/ *(strict CSP `connect-src 'none'` — zero uploads)*
- **Zero runtime dependencies:** runs directly on Node.js `>=22.6` native TypeScript execution or in any modern browser.
- **License:** GNU AGPLv3

## What It Catches

| Category | Examples |
| :--- | :--- |
| **Network** | `curl \| bash`, `irm \| iex`, raw IPs, `/dev/tcp`, URL shorteners |
| **Secrets** | `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `.npmrc`, `.env`, browser profiles, keychains |
| **Privilege** | `sudo`/`doas`, `chmod +s`/`777`, `setcap`, `Set-ExecutionPolicy Bypass` |
| **Persistence** | `crontab`, `systemctl enable`, `LaunchAgents`, `schtasks`, Windows Registry `Run` |
| **Obfuscation** | `eval`/`iex`, recursive Base64 & UTF-16LE `-EncodedCommand`, `atob()`, hex escapes, Trojan Source Bidi, zero-width & Unicode Tag smuggling |
| **Docker Escape** | `--privileged`, `-v /:/host`, `/var/run/docker.sock`, `--pid=host`, `--cap-add=SYS_ADMIN` |

## CLI Usage

```bash
node ./bin/drypipe.ts inspect install.sh
cat install.sh | node ./bin/drypipe.ts --stdin --format sarif --fail-on high
node ./bin/drypipe.ts inspect package.json --format md
```

Formats: `receipt` (default), `json`, `md`, `sarif` (SARIF 2.1.0 for GitHub Code Scanning).

## Testing

```bash
npm test
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and open `good first issue` tickets.

## License

GNU AGPLv3 © 2026 Pratwhou — see [LICENSE](LICENSE).
