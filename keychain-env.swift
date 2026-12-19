// keychain-env: environment variables kept in the macOS Keychain, given only
// to programs you have allowed.
//
// Each entry NAME is two Keychain items, service "keychain-env:NAME":
//   account "variables": VAR=value lines
//   account "approvals": JSON list of allowed program chains
// Items are created by this binary, so the Keychain lets only this binary
// (matched by its code signature) read them without asking.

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
      keychain-env show NAME
          Print the entry's variables, values included, and its allowed programs.
      keychain-env revoke NAME
          Forget every program allowed for the entry.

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

// MARK: - Storage

enum Item: String { case variables, approvals }

func describe(_ status: OSStatus) -> String {
    (SecCopyErrorMessageString(status, nil) as String?) ?? "error \(status)"
}

#if TESTING
// Test builds keep items as files in $KEYCHAIN_ENV_TEST_STORE: the sandbox
// they are tested in cannot reach a keychain.
func itemFile(_ name: String, _ item: Item) -> URL {
    guard let dir = ProcessInfo.processInfo.environment["KEYCHAIN_ENV_TEST_STORE"] else {
        fail("test build: set KEYCHAIN_ENV_TEST_STORE")
    }
    return URL(fileURLWithPath: dir).appendingPathComponent(name + "." + item.rawValue)
}

func readItem(_ name: String, _ item: Item) -> Data? {
    try? Data(contentsOf: itemFile(name, item))
}

func writeItem(_ name: String, _ item: Item, _ data: Data) {
    do { try data.write(to: itemFile(name, item)) } catch { fail("could not save \(name): \(error)") }
}

func deleteItem(_ name: String, _ item: Item) {
    try? FileManager.default.removeItem(at: itemFile(name, item))
}
#else
func itemQuery(_ name: String, _ item: Item) -> [String: Any] {
    [kSecClass as String: kSecClassGenericPassword,
     kSecAttrService as String: "keychain-env:" + name,
     kSecAttrAccount as String: item.rawValue]
}

/// The item's data, or nil if there is none. Any other failure (a refused or
/// cancelled access prompt, a locked keychain) stops the program, so callers
/// never mistake an unreadable entry for an empty one.
func readItem(_ name: String, _ item: Item) -> Data? {
    var query = itemQuery(name, item)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = result as? Data else {
        fail("could not read keychain-env:\(name) \(item.rawValue): \(describe(status))")
    }
    return data
}

func writeItem(_ name: String, _ item: Item, _ data: Data) {
    let query = itemQuery(name, item)
    let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
    if status == errSecSuccess { return }
    guard status == errSecItemNotFound else {
        fail("could not save keychain-env:\(name) \(item.rawValue): \(describe(status))")
    }
    // A new item's access list trusts only the creating program: this one.
    var attributes = query
    attributes[kSecValueData as String] = data
    attributes[kSecAttrLabel as String] = "keychain-env:\(name) \(item.rawValue)"
    attributes[kSecAttrDescription as String] = "keychain-env"
    let added = SecItemAdd(attributes as CFDictionary, nil)
    guard added == errSecSuccess else {
        fail("could not save keychain-env:\(name) \(item.rawValue): \(describe(added))")
    }
}

func deleteItem(_ name: String, _ item: Item) {
    let status = SecItemDelete(itemQuery(name, item) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
        fail("could not delete keychain-env:\(name) \(item.rawValue): \(describe(status))")
    }
}
#endif

// MARK: - Variables

typealias Variables = [(name: String, value: String)]

func decodeVariables(_ data: Data?, _ entry: String) -> Variables {
    guard let data else { return [] }
    guard let text = String(data: data, encoding: .utf8) else { fail("\(entry): stored variables are not UTF-8") }
    return text.split(separator: "\n").compactMap { line in
        guard let eq = line.firstIndex(of: "="), isVariableName(String(line[..<eq])) else { return nil }
        return (String(line[..<eq]), String(line[line.index(after: eq)...]))
    }
}

func encodeVariables(_ variables: Variables) -> Data {
    Data(variables.map { "\($0.name)=\($0.value)\n" }.joined().utf8)
}

// MARK: - Approvals

/// A program that will run: the file actually executed or interpreted, and
/// the SHA-256 of its contents.
struct Program: Codable, Equatable {
    var path: String
    var sha256: String
}

/// The target first, then its interpreter, if it is a script.
typealias Chain = [Program]

func loadApprovals(_ entry: String) -> [Chain] {
    guard let data = readItem(entry, .approvals) else { return [] }
    guard let chains = try? JSONDecoder().decode([Chain].self, from: data) else {
        fail("\(entry): stored approvals are unreadable; `keychain-env revoke \(entry)` clears them")
    }
    return chains
}

func saveApprovals(_ entry: String, _ chains: [Chain]) {
    guard let data = try? JSONEncoder().encode(chains) else { fail("could not encode approvals") }
    writeItem(entry, .approvals, data)
}

func describeChain(_ chain: Chain) -> String {
    chain.count > 1 ? "\(chain[0].path) (run by \(chain[1].path))" : chain[0].path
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

func childEnvironment(_ variables: Variables) -> [String] {
    var result = environment.filter { name, _ in !removedVariables.contains(name) && !name.hasPrefix("DYLD_") }
    for (name, value) in variables { result[name] = value }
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
    let entry = environment["KEYCHAIN_ENV"].flatMap { $0.isEmpty ? nil : $0 } ?? (args[0] as NSString).lastPathComponent
    guard isEntryName(entry) else { fail("unsupported name: \(entry)", 2) }
    let launch = plan(args)
    var variables: Variables = []
    if let data = readItem(entry, .variables) {
        var approvals = loadApprovals(entry)
        if !approvals.contains(launch.chain) {
            let paths = launch.chain.map(\.path)
            let changed = approvals.contains { $0.map(\.path) == paths }
            var reason = "let \(describeChain(launch.chain)) use the “\(entry)” keys"
            if changed { reason += ", although it changed since you allowed it" }
            guard confirm(reason) else { fail("not allowed; \(args[0]) was not started") }
            approvals.removeAll { $0.map(\.path) == paths }
            approvals.append(launch.chain)
            saveApprovals(entry, approvals)
        }
        variables = decodeVariables(data, entry)
    }
    execute(launch, childEnvironment(variables))
}

/// A value starting with ' or " must end with the same quote. Inside,
/// \' (or \") is the quote and \\ a backslash; other backslashes stay. An
/// unquoted value is taken as it is. Errors never include the value.
func parseValue(_ raw: String) -> Result<String, ValueError> {
    guard let quote = raw.first, quote == "'" || quote == "\"" else { return .success(raw) }
    var value = ""
    var i = raw.index(after: raw.startIndex)
    while i < raw.endIndex {
        let c = raw[i]
        let next = raw.index(after: i)
        if c == "\\", next < raw.endIndex, raw[next] == quote || raw[next] == "\\" {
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
    let entry = checkedEntry(args)
    guard confirm("change the “\(entry)” keys") else { fail("not confirmed; nothing changed") }
    var variables = decodeVariables(readItem(entry, .variables), entry)
    var added: [String] = [], changed: [String] = [], removed: [String] = []
    let lines = readLines(prompt: "VAR=value lines for \(entry) (VAR= removes VAR), then Enter and Ctrl-D; input is not shown:\n")
    for (number, line) in lines.enumerated() {
        if line.isEmpty || line.hasPrefix("#") { continue }
        guard let eq = line.firstIndex(of: "="), isVariableName(String(line[..<eq])) else {
            fail("line \(number + 1) is not VAR=value; nothing changed")
        }
        let name = String(line[..<eq])
        let value: String
        switch parseValue(String(line[line.index(after: eq)...])) {
        case .success(let parsed): value = parsed
        case .failure(let error): fail("line \(number + 1): \(name) \(error.message); nothing changed")
        }
        let index = variables.firstIndex { $0.name == name }
        if value.isEmpty {
            if let index { variables.remove(at: index); removed.append(name) }
        } else if let index {
            variables[index].value = value; changed.append(name)
        } else {
            variables.append((name, value)); added.append(name)
        }
    }
    if added.isEmpty && changed.isEmpty && removed.isEmpty {
        warn("nothing changed for \(entry)")
        return
    }
    if variables.isEmpty {
        deleteItem(entry, .variables)
        deleteItem(entry, .approvals)
    } else {
        writeItem(entry, .variables, encodeVariables(variables))
    }
    var summary = "\(entry):"
    if !added.isEmpty { summary += " added " + added.joined(separator: ",") }
    if !changed.isEmpty { summary += " changed " + changed.joined(separator: ",") }
    if !removed.isEmpty { summary += " removed " + removed.joined(separator: ",") }
    warn(summary)
}

func showCommand(_ args: [String]) {
    let entry = checkedEntry(args)
    guard confirm("show the “\(entry)” keys") else { fail("not confirmed") }
    let variables = decodeVariables(readItem(entry, .variables), entry)
    if variables.isEmpty { warn("no variables for \(entry)") }
    for (name, value) in variables { print("\(name)=\(value)") }
    // Comment lines, so the output can be given back to `set`.
    for chain in loadApprovals(entry) { print("# allowed: \(describeChain(chain))") }
}

func revokeCommand(_ args: [String]) {
    let entry = checkedEntry(args)
    deleteItem(entry, .approvals)
    warn("\(entry): no programs are allowed now")
}

let args = Array(CommandLine.arguments.dropFirst())
switch args.first {
case "run": runCommand(Array(args.dropFirst()))
case "set": setCommand(Array(args.dropFirst()))
case "show": showCommand(Array(args.dropFirst()))
case "revoke": revokeCommand(Array(args.dropFirst()))
default: usageExit()
}
