// keychain-env: environment variables kept in the macOS Keychain, given only
// to programs you have allowed.
//
// Every entry lives in one Keychain item: service "keychain-env", account
// "store-N", holding JSON. Each save writes a new item with the next N and
// then removes the older ones, so an interrupted save leaves the previous
// copy, and readers take the highest N. A new item trusts only the program
// that created it: re-saving with a new build (keychain-env migrate) makes
// that build the only one the Keychain lets read it without asking.

import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

let usage = """
    usage:
      keychain-env run COMMAND [ARGS...]
          Run COMMAND with the variables of entry $KEYCHAIN_ENV, or else of the
          entry named after COMMAND. A program not yet allowed for the entry
          needs Touch ID or your password first.
      keychain-env set NAME
          Add or change variables: VAR=value lines on stdin (hidden when typed;
          Enter, then Ctrl-D ends). A value may be quoted: VAR='it\\'s' stores
          it's. VAR= removes VAR. Others are kept.
      keychain-env show [NAME]
          Without NAME, list the entries. With NAME, print its variables as
          VAR="value" lines a POSIX shell can eval, and its allowed programs.
      keychain-env revoke NAME
          Forget every program allowed for the entry.
      keychain-env migrate
          Save the store again with this build, after installing a new one, so
          the Keychain stops asking this build for access.

    """

// MARK: - Output

func warn(_ message: String) {
    FileHandle.standardError.write(Data(("keychain-env: " + message + "\n").utf8))
}

func fail(_ message: String, _ code: Int32 = 1) -> Never {
    warn(message)
    exit(code)
}

func usageExit() -> Never {
    FileHandle.standardError.write(Data(usage.utf8))
    exit(2)
}

// MARK: - Names

func isEntryName(_ s: String) -> Bool {
    !s.isEmpty && s.unicodeScalars.allSatisfy {
        $0.isASCII && (CharacterSet.alphanumerics.contains($0) || "._+-".unicodeScalars.contains($0))
    }
}

func isVariableName(_ s: String) -> Bool {
    guard let first = s.unicodeScalars.first, first == "_" || (first.isASCII && CharacterSet.letters.contains(first))
    else { return false }
    return s.unicodeScalars.allSatisfy { $0 == "_" || ($0.isASCII && CharacterSet.alphanumerics.contains($0)) }
}

// MARK: - Store

/// A program that will run: the file actually executed or interpreted, and
/// the SHA-256 of its contents.
struct Program: Codable, Equatable {
    var path: String
    var sha256: String
}

/// The target first, then its interpreter, if it is a script.
typealias Chain = [Program]

struct Variable: Codable {
    var name: String
    var value: String
}

struct Entry: Codable {
    var variables: [Variable] = []
    var approvals: [Chain] = []
}

struct Store: Codable {
    var entries: [String: Entry] = [:]
}

/// One saved copy of the store: account "store-<generation>", and the cdhash
/// of the build that created it.
struct StoredItem {
    let generation: Int
    let creator: String
    var account: String { "store-\(generation)" }
}

func generation(ofAccount account: String) -> Int? {
    guard account.hasPrefix("store-"), let n = Int(account.dropFirst(6)), n > 0 else { return nil }
    return n
}

func describe(_ status: OSStatus) -> String {
    (SecCopyErrorMessageString(status, nil) as String?) ?? "error \(status)"
}

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

#if TESTING
// Test builds keep items as files in $KEYCHAIN_ENV_TEST_STORE (the sandbox
// they are tested in cannot reach a keychain), take their own cdhash from
// $KEYCHAIN_ENV_TEST_CDHASH, and fail deletes when
// $KEYCHAIN_ENV_TEST_DELETE_FAILS is set.
let testStore: String = {
    guard let dir = ProcessInfo.processInfo.environment["KEYCHAIN_ENV_TEST_STORE"] else {
        fail("test build: set KEYCHAIN_ENV_TEST_STORE")
    }
    return dir
}()

let ownCDHash = ProcessInfo.processInfo.environment["KEYCHAIN_ENV_TEST_CDHASH"] ?? "build-1"
let lockPath = testStore + "/lock"

func testFile(_ account: String, _ suffix: String) -> URL {
    URL(fileURLWithPath: testStore).appendingPathComponent(account + "." + suffix)
}

func listItems() -> [StoredItem] {
    let names = (try? FileManager.default.contentsOfDirectory(atPath: testStore)) ?? []
    return names.compactMap { name in
        guard name.hasSuffix(".data"), let n = generation(ofAccount: String(name.dropLast(5))) else { return nil }
        let account = String(name.dropLast(5))
        let creator = (try? String(contentsOf: testFile(account, "creator"), encoding: .utf8)) ?? ""
        return StoredItem(generation: n, creator: creator)
    }
}

func readItem(_ item: StoredItem) -> Data {
    guard let data = try? Data(contentsOf: testFile(item.account, "data")) else { fail("could not read the store") }
    return data
}

func addItem(_ item: StoredItem, _ data: Data) {
    do {
        try item.creator.write(to: testFile(item.account, "creator"), atomically: true, encoding: .utf8)
        try data.write(to: testFile(item.account, "data"))
    } catch {
        fail("could not save the store: \(error)")
    }
}

func deleteItem(_ item: StoredItem) -> OSStatus {
    if ProcessInfo.processInfo.environment["KEYCHAIN_ENV_TEST_DELETE_FAILS"] != nil { return errSecAuthFailed }
    try? FileManager.default.removeItem(at: testFile(item.account, "creator"))
    try? FileManager.default.removeItem(at: testFile(item.account, "data"))
    return errSecSuccess
}
#else
let service = "keychain-env"
let lockPath = NSHomeDirectory() + "/Library/Caches/keychain-env.lock"

/// The cdhash of this build, which the Keychain's partition list records.
let ownCDHash: String = {
    var code: SecCode?
    var staticCode: SecStaticCode?
    var info: CFDictionary?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
          SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
          SecCodeCopySigningInformation(staticCode, [], &info) == errSecSuccess,
          let unique = (info as? [String: Any])?[kSecCodeInfoUnique as String] as? Data
    else { return "" }
    return hex(unique)
}()

/// Every saved copy, from its attributes only: this reads no secret, so the
/// Keychain does not ask.
func listItems() -> [StoredItem] {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecMatchLimit as String: kSecMatchLimitAll,
        kSecReturnAttributes as String: true,
    ]
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return [] }
    guard status == errSecSuccess, let items = result as? [[String: Any]] else {
        fail("could not list the store: \(describe(status))")
    }
    return items.compactMap { attributes in
        guard let account = attributes[kSecAttrAccount as String] as? String,
              let n = generation(ofAccount: account) else { return nil }
        return StoredItem(generation: n, creator: attributes[kSecAttrComment as String] as? String ?? "")
    }
}

func itemQuery(_ item: StoredItem) -> [String: Any] {
    [kSecClass as String: kSecClassGenericPassword,
     kSecAttrService as String: service,
     kSecAttrAccount as String: item.account]
}

/// Any failure (a refused or cancelled Keychain dialog, a locked keychain)
/// stops the program, so an unreadable store is never taken for an empty one.
func readItem(_ item: StoredItem) -> Data {
    var query = itemQuery(item)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess, let data = result as? Data else {
        fail("could not read the store: \(describe(status))")
    }
    return data
}

/// A new item's access list and partition list name only its creator: this build.
func addItem(_ item: StoredItem, _ data: Data) {
    var attributes = itemQuery(item)
    attributes[kSecValueData as String] = data
    attributes[kSecAttrLabel as String] = "keychain-env"
    attributes[kSecAttrDescription as String] = "keychain-env store"
    attributes[kSecAttrComment as String] = item.creator
    let status = SecItemAdd(attributes as CFDictionary, nil)
    guard status == errSecSuccess else { fail("could not save the store: \(describe(status))") }
}

func deleteItem(_ item: StoredItem) -> OSStatus {
    SecItemDelete(itemQuery(item) as CFDictionary)
}
#endif

/// The newest saved copy, decoded. With hint, says when another build wrote
/// it, which is when the Keychain asks this build for access.
func loadStore(hint: Bool = true) -> (store: Store, items: [StoredItem]) {
    let items = listItems()
    guard let newest = items.max(by: { $0.generation < $1.generation }) else { return (Store(), []) }
    if hint && newest.creator != ownCDHash {
        warn("the store was saved by another build of keychain-env; run `keychain-env migrate` so this one is not asked again")
    }
    guard let store = try? JSONDecoder().decode(Store.self, from: readItem(newest)) else {
        fail("the store (\(newest.account)) is unreadable")
    }
    return (store, items)
}

func encodeStore(_ store: Store) -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    guard let data = try? encoder.encode(store) else { fail("could not encode the store") }
    return data
}

/// Saves a new copy created by this build, then removes the older ones. A
/// copy that cannot be removed stays behind, unused: readers take the newest.
func saveStore(_ store: Store, replacing items: [StoredItem]) {
    let data = encodeStore(store)
    let next = StoredItem(generation: (items.map(\.generation).max() ?? 0) + 1, creator: ownCDHash)
    addItem(next, data)
    for item in items {
        let status = deleteItem(item)
        if status != errSecSuccess && status != errSecItemNotFound {
            warn("could not remove the older copy \(item.account) (\(describe(status))); it is no longer used")
        }
    }
}

/// Runs body holding the store lock, so simultaneous runs cannot undo each
/// other's changes.
func withLock<T>(_ body: () -> T) -> T {
    let fd = open(lockPath, O_CREAT | O_RDWR, 0o600)
    guard fd >= 0 else { fail("cannot open \(lockPath): \(String(cString: strerror(errno)))") }
    flock(fd, LOCK_EX)
    defer { flock(fd, LOCK_UN); close(fd) }
    return body()
}

/// Load, change and, if anything changed, save, under the lock.
func updateStore<T>(_ change: (inout Store) -> T) -> T {
    withLock {
        var (store, items) = loadStore(hint: false)
        let before = encodeStore(store)
        let result = change(&store)
        if encodeStore(store) != before { saveStore(store, replacing: items) }
        return result
    }
}

func describeChain(_ chain: Chain) -> String {
    chain.count > 1 ? "\(printablePath(chain[0].path)) (run by \(printablePath(chain[1].path)))"
        : printablePath(chain[0].path)
}

/// A path on one line: control characters (a newline would end show's
/// comment, and the rest would run when its output is evaluated) and line
/// separators as \u{…}, and a backslash doubled so the two cannot be mixed up.
func printablePath(_ path: String) -> String {
    var out = ""
    for scalar in path.unicodeScalars {
        if scalar == "\\" {
            out += "\\\\"
        } else if scalar.properties.generalCategory == .control || scalar.value == 0x2028 || scalar.value == 0x2029 {
            out += "\\u{" + String(scalar.value, radix: 16) + "}"
        } else {
            out.unicodeScalars.append(scalar)
        }
    }
    return out
}

// MARK: - Confirmation

final class AuthResult: @unchecked Sendable {
    var allowed = false
    var error: String?
}

/// Touch ID or the account password, through macOS: the caller of this
/// program cannot answer it for you. macOS shows
/// "keychain-env is trying to <reason>."
func confirm(_ reason: String) -> Bool {
    #if TESTING
    if let answer = ProcessInfo.processInfo.environment["KEYCHAIN_ENV_TEST_CONFIRM"] {
        FileHandle.standardError.write(Data("[confirm] \(reason)\n".utf8))
        return answer == "yes"
    }
    #endif
    let context = LAContext()
    var error: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
        warn("cannot ask for confirmation: \(error?.localizedDescription ?? "unknown error")")
        return false
    }
    let result = AuthResult()
    let done = DispatchSemaphore(value: 0)
    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { allowed, error in
        result.allowed = allowed
        result.error = error?.localizedDescription
        done.signal()
    }
    done.wait()
    if !result.allowed, let message = result.error { warn(message) }
    return result.allowed
}

// MARK: - Resolving the program to run

let environment = ProcessInfo.processInfo.environment

func isExecutableFile(_ path: String) -> Bool {
    var info = stat()
    return stat(path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFREG && access(path, X_OK) == 0
}

func absolute(_ path: String) -> String {
    path.hasPrefix("/") ? path : FileManager.default.currentDirectoryPath + "/" + path
}

/// Like the shell: a name with a slash is a path, others are looked up in $PATH.
func which(_ command: String) -> String? {
    if command.contains("/") { return isExecutableFile(command) ? absolute(command) : nil }
    for dir in (environment["PATH"] ?? "/usr/bin:/bin").split(separator: ":", omittingEmptySubsequences: false) {
        let candidate = (dir.isEmpty ? "." : String(dir)) + "/" + command
        if isExecutableFile(candidate) { return absolute(candidate) }
    }
    return nil
}

func realPath(_ path: String) -> String? {
    guard let resolved = realpath(path, nil) else { return nil }
    defer { free(resolved) }
    return String(cString: resolved)
}

func contents(_ path: String) -> (data: Data, sha256: String) {
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .alwaysMapped) else {
        fail("cannot read \(path)")
    }
    return (data, SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
}

struct Launch {
    var chain: Chain
    var path: String
    var argv: [String]
}

/// What will actually run, resolved to real files. A script is run through
/// its interpreter directly, so the interpreter checked is the one used.
func plan(_ args: [String]) -> Launch {
    let command = args[0]
    guard let found = which(command), let target = realPath(found) else { fail("\(command): command not found", 127) }
    let (data, hash) = contents(target)
    let rest = Array(args.dropFirst())
    guard data.starts(with: Array("#!".utf8)) else {
        return Launch(chain: [Program(path: target, sha256: hash)], path: target, argv: [command] + rest)
    }
    let lineEnd = data.firstIndex(of: 0x0A) ?? data.endIndex
    guard let line = String(data: data[data.startIndex.advanced(by: 2)..<lineEnd], encoding: .utf8) else {
        fail("\(target): unreadable #! line")
    }
    var words = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\r" }).map(String.init)
    guard !words.isEmpty else { fail("\(target): empty #! line") }
    var interpreter = words.removeFirst()
    if interpreter == "/usr/bin/env" {
        if words.first == "-S" { words.removeFirst() }
        guard let name = words.first, !name.hasPrefix("-"), !name.contains("=") else {
            fail("\(target): unsupported #! line: #!\(line)")
        }
        words.removeFirst()
        guard let path = which(name) else { fail("\(name): command not found (needed by \(target))", 127) }
        interpreter = path
    }
    guard interpreter.hasPrefix("/"), let interpreterPath = realPath(interpreter), isExecutableFile(interpreterPath) else {
        fail("\(target): interpreter \(interpreter) not found", 127)
    }
    let (interpreterData, interpreterHash) = contents(interpreterPath)
    guard !interpreterData.starts(with: Array("#!".utf8)) else {
        fail("\(target): its interpreter \(interpreterPath) is itself a script, which is not supported")
    }
    return Launch(
        chain: [Program(path: target, sha256: hash), Program(path: interpreterPath, sha256: interpreterHash)],
        path: interpreterPath,
        argv: [interpreter] + words + [target] + rest)
}

// MARK: - Environment

/// Variables that make a program load other code, or trust another
/// certificate, removed before an allowed program starts. A variable stored
/// in the entry is set again afterwards.
let removedVariables: Set<String> = [
    "KEYCHAIN_ENV",
    "BASH_ENV", "ENV",
    "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONEXECUTABLE",
    "PYTHONINSPECT", "PYTHONBREAKPOINT",
    "NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS",
    "PERL5LIB", "PERL5OPT", "PERLLIB", "RUBYOPT", "RUBYLIB",
    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
    "DEVELOPER_DIR", "TOOLCHAINS",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
]

func childEnvironment(_ variables: [Variable]) -> [String] {
    var result = environment.filter { name, _ in !removedVariables.contains(name) && !name.hasPrefix("DYLD_") }
    for variable in variables { result[variable.name] = variable.value }
    return result.map { "\($0.key)=\($0.value)" }
}

func execute(_ launch: Launch, _ env: [String]) -> Never {
    func cStrings(_ strings: [String]) -> [UnsafeMutablePointer<CChar>?] { strings.map { strdup($0) } + [nil] }
    let argv = cStrings(launch.argv)
    let envp = cStrings(env)
    execve(launch.path, argv, envp)
    fail("cannot run \(launch.path): \(String(cString: strerror(errno)))", 126)
}

// MARK: - Hidden input

var savedTerminal = termios()

func restoreTerminal() { tcsetattr(STDIN_FILENO, TCSAFLUSH, &savedTerminal) }

func readLines(prompt: String) -> [String] {
    let hidden = isatty(STDIN_FILENO) != 0
    if hidden {
        FileHandle.standardError.write(Data(prompt.utf8))
        tcgetattr(STDIN_FILENO, &savedTerminal)
        var quiet = savedTerminal
        quiet.c_lflag &= ~tcflag_t(ECHO)
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet)
        for sig in [SIGINT, SIGTERM, SIGHUP] {
            signal(sig) { _ in restoreTerminal(); _exit(130) }
        }
    }
    var lines: [String] = []
    while let line = readLine(strippingNewline: true) {
        lines.append(line.hasSuffix("\r") ? String(line.dropLast()) : line)
    }
    if hidden {
        restoreTerminal()
        FileHandle.standardError.write(Data("\n".utf8))
    }
    return lines
}

// MARK: - Commands

func checkedEntry(_ args: [String]) -> String {
    guard args.count == 1 else { usageExit() }
    guard isEntryName(args[0]) else { fail("unsupported name: \(args[0])", 2) }
    return args[0]
}

func runCommand(_ args: [String]) -> Never {
    guard !args.isEmpty else { usageExit() }
    let name = environment["KEYCHAIN_ENV"].flatMap { $0.isEmpty ? nil : $0 } ?? (args[0] as NSString).lastPathComponent
    guard isEntryName(name) else { fail("unsupported name: \(name)", 2) }
    let launch = plan(args)
    guard let entry = loadStore().store.entries[name], !entry.variables.isEmpty else {
        execute(launch, childEnvironment([]))
    }
    if !entry.approvals.contains(launch.chain) {
        let paths = launch.chain.map(\.path)
        let changed = entry.approvals.contains { $0.map(\.path) == paths }
        var reason = "let \(describeChain(launch.chain)) use the “\(name)” keys"
        if changed { reason += ", although it changed since you allowed it" }
        guard confirm(reason) else { fail("not allowed; \(args[0]) was not started") }
        updateStore { store in
            store.entries[name]?.approvals.removeAll { $0.map(\.path) == paths }
            store.entries[name]?.approvals.append(launch.chain)
        }
    }
    execute(launch, childEnvironment(entry.variables))
}

/// A value starting with ' or " must end with the same quote. Inside '...',
/// \' is a quote and \\ a backslash. Inside "...", as in POSIX shells,
/// \" \\ \$ and \` are those characters, so `show` output can be given back.
/// Other backslashes stay. An unquoted value is taken as it is. Errors never
/// include the value.
func parseValue(_ raw: String) -> Result<String, ValueError> {
    guard let quote = raw.first, quote == "'" || quote == "\"" else { return .success(raw) }
    let escapable: Set<Character> = quote == "'" ? ["'", "\\"] : ["\"", "\\", "$", "`"]
    var value = ""
    var i = raw.index(after: raw.startIndex)
    while i < raw.endIndex {
        let c = raw[i]
        let next = raw.index(after: i)
        if c == "\\", next < raw.endIndex, escapable.contains(raw[next]) {
            value.append(raw[next])
            i = raw.index(after: next)
        } else if c == quote {
            guard next == raw.endIndex else {
                return .failure(ValueError("has an unescaped \(quote) inside \(quote)...\(quote); write \\\(quote)"))
            }
            return .success(value)
        } else {
            value.append(c)
            i = next
        }
    }
    return .failure(ValueError("has no closing \(quote)"))
}

struct ValueError: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

func setCommand(_ args: [String]) {
    let name = checkedEntry(args)
    guard confirm("change the “\(name)” keys") else { fail("not confirmed; nothing changed") }
    // Every line is checked before anything changes.
    var updates: [Variable] = []
    let lines = readLines(prompt: "VAR=value lines for \(name) (VAR= removes VAR), then Enter and Ctrl-D; input is not shown:\n")
    for (number, line) in lines.enumerated() {
        if line.isEmpty || line.hasPrefix("#") { continue }
        guard let eq = line.firstIndex(of: "="), isVariableName(String(line[..<eq])) else {
            fail("line \(number + 1) is not VAR=value; nothing changed")
        }
        let variable = String(line[..<eq])
        switch parseValue(String(line[line.index(after: eq)...])) {
        case .success(let value): updates.append(Variable(name: variable, value: value))
        case .failure(let error): fail("line \(number + 1): \(variable) \(error.message); nothing changed")
        }
    }
    let (added, changed, removed) = updateStore { store -> ([String], [String], [String]) in
        var entry = store.entries[name] ?? Entry()
        var added: [String] = [], changed: [String] = [], removed: [String] = []
        for update in updates {
            let index = entry.variables.firstIndex { $0.name == update.name }
            if update.value.isEmpty {
                if let index { entry.variables.remove(at: index); removed.append(update.name) }
            } else if let index {
                entry.variables[index].value = update.value; changed.append(update.name)
            } else {
                entry.variables.append(update); added.append(update.name)
            }
        }
        store.entries[name] = entry.variables.isEmpty ? nil : entry
        return (added, changed, removed)
    }
    if added.isEmpty && changed.isEmpty && removed.isEmpty {
        warn("nothing changed for \(name)")
        return
    }
    var summary = "\(name):"
    if !added.isEmpty { summary += " added " + added.joined(separator: ",") }
    if !changed.isEmpty { summary += " changed " + changed.joined(separator: ",") }
    if !removed.isEmpty { summary += " removed " + removed.joined(separator: ",") }
    warn(summary)
}

/// Double-quoted for POSIX shells: inside "...", only " \\ $ and ` are
/// special, and a backslash makes each literal. Values never hold a newline.
func shellQuoted(_ value: String) -> String {
    var quoted = "\""
    for c in value {
        if c == "\"" || c == "\\" || c == "$" || c == "`" { quoted.append("\\") }
        quoted.append(c)
    }
    return quoted + "\""
}

func showCommand(_ args: [String]) {
    if args.isEmpty {
        let names = loadStore().store.entries.keys.sorted()
        if names.isEmpty { warn("no entries") }
        for name in names { print(name) }
        return
    }
    let name = checkedEntry(args)
    guard confirm("show the “\(name)” keys") else { fail("not confirmed") }
    guard let entry = loadStore().store.entries[name] else { fail("no entry \(name)") }
    // VAR="value" lines that a POSIX shell can eval and `set` reads back;
    // the allowed programs as comments, which both skip.
    for variable in entry.variables { print("\(variable.name)=\(shellQuoted(variable.value))") }
    for chain in entry.approvals { print("# allowed: \(describeChain(chain))") }
}

func revokeCommand(_ args: [String]) {
    let name = checkedEntry(args)
    let found = updateStore { store -> Bool in
        guard store.entries[name] != nil else { return false }
        store.entries[name]?.approvals = []
        return true
    }
    guard found else { fail("no entry \(name)") }
    warn("\(name): no programs are allowed now")
}

func migrateCommand(_ args: [String]) {
    guard args.isEmpty else { usageExit() }
    let message = withLock { () -> String in
        let items = listItems()
        guard let newest = items.max(by: { $0.generation < $1.generation }) else { return "nothing stored yet" }
        if newest.creator == ownCDHash && items.count == 1 { return "the store is already saved by this build" }
        let (store, _) = loadStore(hint: false)
        saveStore(store, replacing: items)
        return "saved the store with this build; the Keychain will not ask it again"
    }
    warn(message)
}

let args = Array(CommandLine.arguments.dropFirst())
switch args.first {
case "run": runCommand(Array(args.dropFirst()))
case "set": setCommand(Array(args.dropFirst()))
case "show": showCommand(Array(args.dropFirst()))
case "revoke": revokeCommand(Array(args.dropFirst()))
case "migrate": migrateCommand(Array(args.dropFirst()))
default: usageExit()
}
