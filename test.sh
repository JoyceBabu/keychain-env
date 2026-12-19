#!/bin/bash
# Tests for a TESTING build of keychain-env (see Makefile: make test).
# The test build stores items as files and takes its confirmation answer
# from KEYCHAIN_ENV_TEST_CONFIRM (yes/no), so this runs without a keychain
# or a person.
set -u
bin=${1:?usage: test.sh PATH-TO-TEST-BUILD}
work=$(mktemp -d "${TMPDIR:-/tmp}/keychain-env-test.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
export KEYCHAIN_ENV_TEST_STORE=$work/store
mkdir -p "$KEYCHAIN_ENV_TEST_STORE" "$work/bin" "$work/other"
failures=0

check() {  # check NAME EXPECTED ACTUAL
  if [[ $2 == "$3" ]]; then
    echo "ok   $1"
  else
    echo "FAIL $1"; echo "  expected: $(printf %q "$2")"; echo "  actual:   $(printf %q "$3")"
    failures=$((failures + 1))
  fi
}

kce() { "$bin" "$@"; }
yes_() { KEYCHAIN_ENV_TEST_CONFIRM=yes "$bin" "$@"; }
no_() { KEYCHAIN_ENV_TEST_CONFIRM=no "$bin" "$@"; }

# A script target that prints its arguments and the variables under test.
cat > "$work/bin/tool" <<'EOF'
#!/bin/sh -e
echo "args: $*"
case $- in *e*) echo "flags: e" ;; *) echo "flags: no e" ;; esac
env | grep -E '^(ABC|DEF|BCD|KEYCHAIN_ENV|PYTHONPATH|DYLD_[A-Z_]*|NODE_OPTIONS|KEEP_ME)=' | sort
EOF
chmod +x "$work/bin/tool"
export PATH="$work/bin:$PATH"

# --- set and show
check "set adds" "keychain-env: tool: added ABC,BCD" "$(printf 'ABC=1\nBCD=2\n' | yes_ set tool 2>&1 | grep -v '^\[confirm\]')"
check "set merges, VAR= removes" "keychain-env: tool: added DEF removed BCD" \
  "$(printf 'DEF=3\nBCD=\n' | yes_ set tool 2>&1 | grep -v '^\[confirm\]')"
check "show" $'ABC=1\nDEF=3' "$(yes_ show tool 2>/dev/null)"
check "show asks first" "[confirm] show the “tool” keys" "$(yes_ show tool 2>&1 >/dev/null)"
check "set asks first" "[confirm] change the “tool” keys" "$(printf 'X=1\nX=\n' | yes_ set tool 2>&1 | head -1)"
check "show refused" "keychain-env: not confirmed" "$(no_ show tool 2>&1 | grep -v '^\[confirm\]')"
printf 'ABC=changed\n' | no_ set tool >/dev/null 2>&1
check "set refused changes nothing" $'ABC=1\nDEF=3' "$(yes_ show tool 2>/dev/null)"
check "bad line" "keychain-env: line 2 is not VAR=value; nothing changed" \
  "$(printf 'ABC=x\nnope\n' | yes_ set tool 2>&1 | grep -v '^\[confirm\]')"
check "bad line changes nothing" $'ABC=1\nDEF=3' "$(yes_ show tool 2>/dev/null)"
printf 'ABC=one = two "q" *\n' | yes_ set tool >/dev/null 2>&1
check "odd values kept exactly" 'ABC=one = two "q" *' "$(yes_ show tool 2>/dev/null | head -1)"
printf '%s\n' "Q1='a b'" 'Q2="x=\"y\""' "Q3='it\\'s'" "Q4='\\'q\\''" 'Q5=a\b' "Q6='end\\\\'" "Q7='a\\b'" "Q8=a'b" \
  | yes_ set quotes >/dev/null 2>&1
check "quoted values" "Q1=a b
Q2=x=\"y\"
Q3=it's
Q4='q'
Q5=a\\b
Q6=end\\
Q7=a\\b
Q8=a'b" "$(yes_ show quotes 2>/dev/null)"
check "unescaped quote inside quotes" "keychain-env: line 2: K2 has an unescaped ' inside '...'; write \\'; nothing changed" \
  "$(printf '%s\n' "K1=ok" "K2='it's'" | yes_ set quotes 2>&1 | grep -v '^\[confirm\]')"
check "missing closing quote" "keychain-env: line 1: K has no closing \"; nothing changed" \
  "$(printf '%s\n' 'K="half' | yes_ set quotes 2>&1 | grep -v '^\[confirm\]')"
check "errors keep nothing" "" "$(yes_ show quotes 2>/dev/null | grep '^K')"
printf "Q1=''\n" | yes_ set quotes >/dev/null 2>&1
check "quoted empty value removes" "Q2" "$(yes_ show quotes 2>/dev/null | head -1 | cut -d= -f1)"
check "empty input" "keychain-env: nothing changed for tool" "$(yes_ set tool < /dev/null 2>&1 | grep -v '^\[confirm\]')"
check "bad entry name" "keychain-env: unsupported name: a b" "$(yes_ set 'a b' 2>&1 </dev/null)"

# --- run: first use needs confirmation
out=$(no_ run tool 2>&1)
check "unapproved run refused" \
  "[confirm] let $(realpath "$work/bin/tool") (run by /bin/sh) use the “tool” keys"$'\n'"keychain-env: not allowed; tool was not started" "$out"
out=$(yes_ run tool -t -- --x 2>&1)
check "approved run" "[confirm] let $(realpath "$work/bin/tool") (run by /bin/sh) use the “tool” keys
args: -t -- --x
flags: e
ABC=one = two \"q\" *
DEF=3" "$out"
check "second run needs no confirmation" "" "$(no_ run tool 2>&1 | grep '^\[confirm\]\|not allowed')"
check "show lists allowed program" "# allowed: $(realpath "$work/bin/tool") (run by /bin/sh)" "$(yes_ show tool 2>/dev/null | tail -1)"

# --- environment cleaning
out=$(KEYCHAIN_ENV_TEST_CONFIRM=no PYTHONPATH=/evil DYLD_INSERT_LIBRARIES=/evil.dylib NODE_OPTIONS=--require=/evil KEEP_ME=1 "$bin" run tool 2>&1)
check "injection variables removed, others kept" "args: "$'\n'"flags: e
ABC=one = two \"q\" *
DEF=3
KEEP_ME=1" "$out"
printf 'NODE_OPTIONS=--max-old-space-size=4096\n' | yes_ set tool >/dev/null 2>&1
check "entry may set a removed variable" "NODE_OPTIONS=--max-old-space-size=4096" \
  "$(NODE_OPTIONS=--evil no_ run tool 2>&1 | grep NODE_OPTIONS)"
printf 'NODE_OPTIONS=\n' | yes_ set tool >/dev/null 2>&1

# --- changes to the program or its interpreter
echo "# edited" >> "$work/bin/tool"
check "edited script asks again" \
  "[confirm] let $(realpath "$work/bin/tool") (run by /bin/sh) use the “tool” keys, although it changed since you allowed it" \
  "$(no_ run tool 2>&1 | head -1)"
yes_ run tool >/dev/null 2>&1
check "approval replaced, not added" 1 "$(yes_ show tool 2>/dev/null | grep -c '^# allowed')"

cat > "$work/bin/envtool" <<'EOF'
#!/usr/bin/env bash
echo "bash: $BASH"
EOF
chmod +x "$work/bin/envtool"
printf 'ABC=1\n' | yes_ set envtool >/dev/null 2>&1
bash_path=$(realpath "$(command -v bash)")
check "env shebang resolves interpreter" "[confirm] let $(realpath "$work/bin/envtool") (run by $bash_path) use the “envtool” keys" \
  "$(yes_ run envtool 2>&1 | head -1)"
check "env shebang runs that interpreter" "bash: $bash_path" "$(no_ run envtool 2>/dev/null)"
cp /bin/bash "$work/other/bash"
check "different interpreter on PATH asks again" \
  "[confirm] let $(realpath "$work/bin/envtool") (run by $(realpath "$work/other/bash")) use the “envtool” keys" \
  "$(PATH="$work/other:$PATH" no_ run envtool 2>&1 | head -1)"

check "same name, other file asks again" "[confirm] let $(realpath "$work/other/bash") use the “tool” keys" \
  "$(KEYCHAIN_ENV=tool PATH="$work/other:$PATH" no_ run bash -c true 2>&1 | head -1)"

# --- entry selection
printf 'ABC=from-pi\n' | yes_ set pi >/dev/null 2>&1
check "KEYCHAIN_ENV picks the entry, approvals are per entry" \
  "[confirm] let $(realpath "$work/bin/tool") (run by /bin/sh) use the “pi” keys" \
  "$(KEYCHAIN_ENV=pi yes_ run tool 2>&1 | head -1)"
check "KEYCHAIN_ENV not passed on, entry values used" "ABC=from-pi" \
  "$(KEYCHAIN_ENV=pi no_ run tool 2>&1 | grep -E '^(ABC|KEYCHAIN_ENV)=')"

# --- no entry, missing command, revoke, removal
ln -s tool "$work/bin/tool-without-entry"
check "no entry: runs without asking" "args: x" "$(no_ run tool-without-entry x 2>&1 | head -1)"
check "missing command" "keychain-env: no-such-command: command not found / 127" \
  "$(no_ run no-such-command 2>&1) / $(no_ run no-such-command >/dev/null 2>&1; echo $?)"
check "revoke" "keychain-env: tool: no programs are allowed now" "$(kce revoke tool 2>&1)"
check "after revoke asks again" "[confirm] let $(realpath "$work/bin/tool") (run by /bin/sh) use the “tool” keys" \
  "$(no_ run tool 2>&1 | head -1)"
yes_ show tool 2>/dev/null | grep -v '^#' | sed 's/=.*/=/' | yes_ set tool >/dev/null 2>&1
check "removing every variable deletes the entry" "" "$(ls "$KEYCHAIN_ENV_TEST_STORE" | grep '^tool\.')"
check "usage" 2 "$(kce >/dev/null 2>&1; echo $?)"

echo
if (( failures )); then echo "$failures failed"; exit 1; fi
echo "all passed"
