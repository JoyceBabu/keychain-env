# keychain-env

Keeps environment variables (API keys) in the macOS Keychain and gives them
only to programs you have allowed, after Touch ID or your password.

```sh
keychain-env set pi                                  # add or change pi's variables
alias pi='KEYCHAIN_ENV=pi keychain-env run srt-agent run pi'
pi                                                   # first time: Touch ID, then runs
```

## Commands

| Command | What it does |
|---|---|
| `keychain-env run COMMAND [ARGS...]` | Runs COMMAND with the variables of entry `$KEYCHAIN_ENV`, or else of the entry named after COMMAND. A program not yet allowed for that entry needs Touch ID or your password first. |
| `keychain-env set NAME` | Asks for Touch ID or your password, then reads `VAR=value` lines (hidden when typed; Enter, then Ctrl-D). Adds or changes those variables and keeps the others. A value may be quoted, see below. `VAR=` (or `VAR=''`) removes `VAR`. Removing the last one deletes the entry. |
| `keychain-env show NAME` | After Touch ID or your password, prints the variables, values included, and the allowed programs as `# allowed:` lines. The output can be given back to `set`. |
| `keychain-env revoke NAME` | Forgets every program allowed for the entry. Needs no confirmation. |

**Values in `set`:**

| You type | Stored |
|---|---|
| `KEY=a b` | `a b` (unquoted: taken as it is, backslashes included) |
| `KEY='a b'` or `KEY="a b"` | `a b` |
| `KEY='it\'s'`, `KEY="say \"hi\""` | `it's`, `say "hi"` |
| `KEY='end\\'` | `end\` (`\\` is a backslash inside quotes; any other backslash stays) |
| `KEY='it's'` | error: unescaped quote, nothing saved |
| `KEY='half` | error: no closing quote, nothing saved |

`keychain-env` has no options of its own, so everything after `run` goes to
the command unchanged. `KEYCHAIN_ENV` is removed before the command starts.

## How it protects the keys

- **Only this binary reads the entries silently.** Each entry is stored as
  two Keychain items (service `keychain-env:NAME`, accounts `variables` and
  `approvals`), created by `keychain-env` itself, so the Keychain lets only
  this binary, matched by its code signature, read them without asking. Any
  other program, `security` included, gets a macOS dialog it cannot answer
  for you.
- **Programs are allowed per entry, by content.** An approval records the
  real path and SHA-256 of the program that will run. For a script, it also
  records its interpreter, found the way the kernel would find it,
  `/usr/bin/env` included. `keychain-env` then runs that interpreter
  directly, so the interpreter it checked is the one that runs. A different
  file, an edited script or another interpreter earlier on `PATH` needs
  Touch ID again. An edited program says "changed since you allowed it".
- **Code-loading variables are removed.** These variables make a program
  load other code or trust other certificates: `DYLD_*`, `PYTHONPATH` and
  other `PYTHON*` hooks, `NODE_OPTIONS`, `NODE_PATH`, `BASH_ENV`, `ENV`,
  Perl, Ruby and Java option variables, `DEVELOPER_DIR`, `TOOLCHAINS` and
  CA-bundle variables. They are removed before the program starts. A
  variable stored in the entry is set again afterwards, so you can still
  set them on purpose.
- **It can't be tampered with in place.** The binary is signed with the
  hardened runtime, so `DYLD_INSERT_LIBRARIES` cannot load code into it.
  `make install` puts it root-owned into `/usr/local/bin`.

## Limits

This stops silent, untargeted theft. Examples: a package or tool sweeping
your Keychain or dotfiles for keys, or calling `keychain-env show`. It does
not stop an attacker who targets your setup:

- **An allowed program can be steered.** Approval covers the program, not
  its arguments. `srt-agent exec …` and `pi -p "…"` run with the keys too.
- **Only the files it checks are covered.** The script and its interpreter
  are checked, not what they load. For example, Python's standard library or
  `node_modules` under `/opt/homebrew`, which your user can write.
- **The program's own settings can redirect the keys.** srt-agent's
  `config.jsonc`, a `notify` program, pi's extensions, `PATH` lookups made by
  the program, `SRT_AGENT_SRT` and similar variables. Put such variables in
  the entry if you rely on them.
- **After launch, the keys are out.** They are in the program's
  environment, and inside srt-agent's sandbox the agent's commands can read
  them.
- **A fake `keychain-env` gets the real dialog.** If something runs a fake
  `keychain-env`, macOS shows its usual "wants to access" dialog, and that
  dialog looks genuine. Deny Keychain dialogs you did not expect.
- **A script can change between the check and the start.** The file is
  checked, then run, so a race can swap it in between.

Use API keys with narrow permissions and spending limits all the same.

## Build and install

```sh
make test             # 37 checks against a test build: file store, scripted answers
make install          # sign ad hoc (hardened runtime), copy to /usr/local/bin with sudo
make install-signed   # the same, signed with your certificate (below)
```

**Ad hoc signing** (`make install`) needs no setup, but the Keychain then
trusts exactly that build. After each rebuild, every item shows the
Keychain dialog once for the new build: click Always Allow.

**Signing with a certificate** (`make install-signed`) keeps the Keychain's
trust across rebuilds. It unlocks the signing keychain, which asks for that
keychain's password. Then it signs with the certificate named
`keychain-env` and locks the keychain again, even if signing fails or is
interrupted. `IDENTITY` (a name or SHA-1) and `SIGNING_KEYCHAIN` (default
`~/Library/Keychains/signing.keychain-db`) can be passed to `make` or put
in a `local.mk` next to the Makefile, which is not committed.

Anyone who can use the certificate's private key can sign a binary the
Keychain trusts, so the key lives in its own keychain, unlocked only while
signing. A self-signed certificate is enough: no Apple Developer account
is needed. One-time setup:

```sh
# A keychain just for signing (asks for its own password), locking on
# sleep and after 5 minutes in case it is ever left unlocked.
security create-keychain ~/Library/Keychains/signing.keychain-db
security set-keychain-settings -l -u -t 300 ~/Library/Keychains/signing.keychain-db

# A self-signed code-signing certificate, imported into it.
cd "$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=keychain-env" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=critical,codeSigning" \
  -keyout key.pem -out cert.pem
openssl pkcs12 -export -legacy -inkey key.pem -in cert.pem -out kce.p12 -passout pass:import  # LibreSSL: no -legacy
security import kce.p12 -k ~/Library/Keychains/signing.keychain-db -P import
rm -f key.pem kce.p12
```

`make install-signed` names the keychain to `codesign` directly, so it
need not be on your keychain search list. When `codesign` asks to use the
key, click **Allow**, not **Always Allow**: "Always Allow" lets any program
running `codesign` sign with it while the keychain is unlocked. If `codesign` rejects the certificate as
untrusted, trust it for code signing only:
`security add-trusted-cert -r trustRoot -p codeSign -k ~/Library/Keychains/signing.keychain-db cert.pem`.

**Building inside srt-agent** needs the `lang/swift` group
(`examples/groups/lang/swift.jsonc` in the srt-agent repository). The
Makefile gives the compiler a temp folder under `build/`, because the xcrun
shims point `TMPDIR` at your real temp folder. It also works around a
Command Line Tools release that installs the SwiftBridging module map twice.

## Moving from the bash version

The bash script stored entries under service `keychain-env-NAME`. This
version uses `keychain-env:NAME` and does not read the old ones. Show and
re-enter the old values, then delete the old entry:

```sh
security find-generic-password -a "$USER" -s keychain-env-pi -w | base64 -d | keychain-env set pi
security delete-generic-password -a "$USER" -s keychain-env-pi
```
