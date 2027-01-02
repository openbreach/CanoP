# Free and Pro

CanoP is free and open source under the [MIT License](LICENSE). A paid version, CanoP Pro, is planned but not available yet.

The short version: **analysis within one file is free, analysis across a whole project is Pro.**

| Area | Free | Pro (planned) |
| --- | --- | --- |
| Taint analysis | Within a file, including calls between its functions and classes | Across files |
| Secrets, weak cryptography, and insecure settings | Yes | Yes |
| Languages | Every supported language | Same languages |
| Sources, sinks, and sanitizers | All of them | Same set |
| Command line and CI gates | Yes | Yes |
| JSON, SARIF, and fix prompts | Yes | Yes |
| Benchmarks and test cases | Yes | Same set |
| Team features, such as shared history and policies | No | Yes |

## What you can rely on

- Free features stay free. Nothing released in the free version will move to Pro. Features can still be replaced or removed for everyone; the [changelog](CHANGELOG.md) lists when that happens.
- Languages and detection rules are never paid.
- The free version works on its own and does not need Pro or an account.

See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) for what the free version does not catch today.
