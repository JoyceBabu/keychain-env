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
| `keychain-env show` | Lists the entries. |
| `keychain-env show NAME` | After Touch ID or your password, prints the variables as `VAR="value"` lines, values included, and the allowed programs as `# allowed:` lines (control characters in a path, such as a newline, shown as `\u{a}`, so each stays one comment line). Any POSIX shell can `eval` the output, and it can be given back to `set` unchanged. |
| `keychain-env revoke NAME` | Forgets every program allowed for the entry. Needs no confirmation. |
| `keychain-env migrate` | Saves the store again with the running build, so the Keychain trusts only it. `make install` runs it for you. |

**Values in `set`:**

| You type | Stored |
|---|---|
| `KEY=a b` | `a b` (unquoted: taken as it is, backslashes included) |
| `KEY='a b'` or `KEY="a b"` | `a b` |
| `KEY='it\'s'` | `it's` (inside `'…'`, `\'` is a quote and `\\` a backslash) |
| `KEY="say \"hi\" \$HOME"` | `say "hi" $HOME` (inside `"…"`, as in POSIX shells, `\"` `\\` `\$` and `` \` `` are those characters) |
| `KEY='end\\'` | `end\` (any other backslash inside quotes stays) |
| `KEY='it's'` | error: unescaped quote, nothing saved |
| `KEY='half` | error: no closing quote, nothing saved |

`show NAME` prints values the way a POSIX shell reads them: `"…"` with
`"`, `\`, `$` and `` ` `` escaped. So `eval "$(keychain-env show pi)"`
sets the variables in your shell, and nothing in a value is run or
expanded. The keys then live in that shell, and once exported, every
program started from it gets them, which is what `run` avoids.

`keychain-env` has no options of its own, so everything after `run` goes to
the command unchanged. `KEYCHAIN_ENV` is removed before the command starts.

## How it protects the keys

- **Only this build reads the store silently.** All entries are kept in one
  Keychain item (service `keychain-env`), and every save creates it anew
  with the running build. A new item's trusted-programs list and partition
  list name only its creator. Any other program, `security` and other
  builds of `keychain-env` included, gets a macOS dialog it cannot answer
  for you.
- **Saves can't lose the store.** Each save writes a new copy
  (`store-N+1`) before removing the older one. Readers take the newest copy,
  so an interrupted save, or an older copy macOS won't let it remove, leaves
  a complete store behind. A lock file stops simultaneous runs from undoing
  each other's changes.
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
make test             # 63 checks against a test build: file store, scripted answers
make install          # sign ad hoc (hardened runtime), copy to /usr/local/bin with sudo, migrate
make install-signed   # the same, signed with your certificate (below)
```

**After installing a new build**, the Keychain doesn't know it yet: macOS
asks once before the new build may read the store. That happens during the
`keychain-env migrate` step, which re-creates the store with the new build,
so later launches are silent. Click **Allow**, not Always Allow: the new
item trusts the new build anyway, and Always Allow would leave a permanent
grant behind if the dialog ever came from something else. Removing the
older copy may ask too; denying it is harmless, the copy is no longer used.

Reading a Keychain item runs two independent checks, and each has its own
dialog:

| Dialog | Check | Who passes it |
|---|---|---|
| "wants to **use** your confidential information stored in …" | the item's trusted-programs list | the build that created the item, or with a certificate, any build signed by it |
| "wants to **access** key … enter the keychain password" | the item's partition list | only the exact build (`cdhash:`): Apple's `securityd` gives a stable `teamid:` only to code signed with an Apple-issued certificate |

So an ad hoc build (`make install`) gets both dialogs once per install. A
build signed with your own certificate (`make install-signed`) gets only
the second: a self-signed certificate never carries a Team ID, so it can't
avoid the partition check. The certificate saves one dialog per install.

**Signing with a certificate** (`make install-signed`) unlocks the signing
keychain, which asks for that keychain's password. Then it signs with the
certificate named `keychain-env` and locks the keychain again, even if
signing fails or is interrupted. `IDENTITY` (a name or SHA-1) and
`SIGNING_KEYCHAIN` (default `~/Library/Keychains/signing.keychain-db`) can
be passed to `make` or put in a `local.mk` next to the Makefile, which is
not committed.

Anyone who can use the certificate's private key can sign a binary that
passes the trusted-programs check, so the key lives in its own keychain,
unlocked only while signing. It's a self-signed certificate, so no Apple
Developer account is needed. One-time setup:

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
running `codesign` sign with it while the keychain is unlocked. If
`codesign` rejects the certificate as untrusted, trust it for code signing
only:
`security add-trusted-cert -r trustRoot -p codeSign -k ~/Library/Keychains/signing.keychain-db cert.pem`.

**Building inside srt-agent** needs the `lang/swift` group
(`examples/groups/lang/swift.jsonc` in the srt-agent repository). The
Makefile gives the compiler a temp folder under `build/`, because the xcrun
shims point `TMPDIR` at your real temp folder. It also works around a
Command Line Tools release that installs the SwiftBridging module map twice.
