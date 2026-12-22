<!--
SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
SPDX-License-Identifier: Apache-2.0
-->

# Install card: a goatrope tap on a Raspberry Pi

One page, in order. Every name in angle brackets is yours to fill in.

**Before you start.** Ubuntu Server 24.04 or 26.04 is installed, you can log in
over the **management** interface (Wi-Fi or a third Ethernet port), and the Pi has
internet access for the packages. Decide the mode:

- **inline**: the Pi sits in the link. **The link is down whenever the Pi is off,
  restarting or hung.**
- **listen**: a tap device or a switch mirror port carries the link and hands the
  Pi a copy. The link does not depend on the Pi.

1. **Packages.**
   `sudo apt-get install -y tcpdump ethtool`

2. **Prepare the binary.** [Verify the release](#verify-the-release) and
   enter the extracted directory. If you [built from source](../README.md#install),
   stay in the checkout. Check that `./bin/goatrope --help` prints usage information.

3. **Find the ports.** `ip -br link`. The two tap ports have no address and are not
   the interface you are logged in over. USB adapters are named `enx<mac>`.

4. **Write the declaration** at `/etc/goatrope/goatrope.toml`, starting from
   `examples/inline.toml` or `examples/listen-copper-tap.toml`. Fill in `ports`,
   `management`, the recording `filter` (`""` for every frame), `file_mb` and
   `files`. Check it: `./bin/goatrope validate --config /etc/goatrope/goatrope.toml`

5. **Cable the link** (inline: one side of the link to each tap port; listen: the
   tap device's outputs or the mirror port to the tap ports).

6. **Install.** `sudo ./bin/goatrope install --config /etc/goatrope/goatrope.toml`
   It refuses, changing nothing, if a port carries your session, the default route
   or an address. It prints the mode, the ports, the recorder and the result of
   the check.

7. **Check.** `sudo goatrope check` prints `result: matches the declaration` and
   exits 0. Exit 3 means something differs; each `DIFF` line says what.

8. **Prove it.** Inline: traffic passes between the two sides. Both modes:
   `sudo goatrope status` shows the recorder active and files growing in
   `/var/lib/goatrope/record`.

9. **Restart test.** `sudo reboot`. Inline: the link is down until the Pi is back.
   Then `sudo goatrope check` exits 0 with no one touching it.

**Remove.** `sudo goatrope uninstall` restores the ports and removes everything
goatrope wrote; the declaration and recordings are kept. `sudo goatrope uninstall
--purge` removes those too.

## Verify the release

Use GitHub CLI and Cosign in an empty directory. Some versions of `gh`
require a login even for public releases. If yours does, confirm you're
signed in with `gh auth status --hostname github.com` before downloading.

Run `cosign version` before you verify this legacy bundle. Use Cosign
2.6.5 or later in the 2.x series, or 3.1.3 or later in the 3.x series.
[Older versions](https://github.com/sigstore/cosign/security/advisories/GHSA-fx35-mq7g-6g98)
can skip the certificate identity and issuer checks.

This example uses
[0.4.2](https://github.com/USAREUR-AF/goatrope/releases/tag/goatrope-v0.4.2).
The commands verify the signed checksum list and the archive before
extraction. If any step fails, stop and resolve the error before you continue.

```sh
version=0.4.2 &&
tag="goatrope-v$version" &&
gh release download "$tag" --repo USAREUR-AF/goatrope \
  --pattern "goatrope-$version.tar.gz" --pattern SHA256SUMS --pattern SHA256SUMS.cosign-bundle &&
cosign verify-blob --bundle SHA256SUMS.cosign-bundle \
  --certificate-identity "https://github.com/USAREUR-AF/goatrope/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS &&
sha256sum -c SHA256SUMS &&
tar -xzf "goatrope-$version.tar.gz" &&
cd "goatrope-$version"
```

Expect `Verified OK` from Cosign and `OK` next to the archive name.
On success, you are in the extracted directory. Finish step 2 by checking
`./bin/goatrope --help`.
