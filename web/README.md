# KubePQC console

From this directory, using Node.js 22 and npm, run

```sh
npm ci --ignore-scripts
npm test
npm run build
```

The build produces local scripts, styles, font and license files under
`../cmd/kubepqc/ui`. Rebuild the Go binary after changing these assets.
The running console needs no CDN, Node.js server or external font request.

For a **synthetic preview**, use `npm run preview` and open
[localhost](http://127.0.0.1:4187/). The preview serves only the sample
fixture and local assets. Stop it with Ctrl+C. The production build excludes
the test directory and never falls back to sample data.

## Reading the inventory

For an extended scan, use the coverage strip to open node reports, image
evidence, reported operations, traffic samples or certificate inventory.
Image coverage counts Pod containers with imported evidence. Certificate
counts include repeated observations. Select a node and open **Host file
coverage** to inspect omitted and rejected inputs. In a CA bundle, search
by issuer digest, expiry year, public key or signature algorithm.


- Select a namespace in the sidebar or header. The chart and score use
  that scope. The score comes from the scanner. An em dash means there
  was no score for that scope.
- Choose **Needs action** to see follow-up steps, including on findings
  where a particular signature or handshake was validated.
- Select an algorithm bar to narrow the table, or combine a family with
  status, kind, posture and free text. Press `/` to focus search.
  If a family is selected the badge represents that family's checks only.
  An invalid check takes precedence, then validated, then discovered.
  Each finding can contribute to multiple families, once per family.
- Select a resource name to inspect all checks independently, including
  signature verification, trust, TLS fallback and scanner notes. Use
  **Scan details** to inspect gaps, counts, versions and storage status.
- The latest scan refreshes every 15 seconds. Select a saved scan in
  the header to pause updates and inspect that snapshot. **Export JSON**
  downloads the complete selected report, including hidden findings.
  Treat exported inventory as sensitive operational data.
- The moon or sun control changes the theme and stores only that preference
  in this browser.

The interface applies the unslop design guidance by
[Damir Sokolovsky](https://heydamir.design/unslop)
([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)).
