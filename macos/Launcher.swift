import AppKit
import CommonCrypto
import CryptoKit
import Security
import WebKit

private struct GoogleCredentials: Decodable {
    let google_password: String
    let social_password: String?
    let authenticator_address: String?
    let twofa_url: String?
    let backup_codes: String?
    let recovery_email: String
    let sms_phone: String?
    let register_name: String?
    let birthday: String?
    let gender: String?

    var isEmpty: Bool {
        google_password.isEmpty
            && (social_password ?? "").isEmpty
            && (authenticator_address ?? "").isEmpty
            && (twofa_url ?? "").isEmpty
            && (backup_codes ?? "").isEmpty
            && recovery_email.isEmpty
            && (sms_phone ?? "").isEmpty
            && (register_name ?? "").isEmpty
            && (birthday ?? "").isEmpty
            && (gender ?? "").isEmpty
    }
}

private func checkKeychain(_ status: OSStatus) throws {
    guard status == errSecSuccess else {
        throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
}

private func vaultDirectory() throws -> URL {
    let files = FileManager.default
    let support = try files.url(
        for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
    )
    let directory = support.appendingPathComponent("IP 验收台", isDirectory: true)
    try files.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    return directory
}

private func vaultSymmetricKey(in directory: URL) throws -> SymmetricKey {
    let files = FileManager.default
    let keyFile = directory.appendingPathComponent(".vault.key")
    if files.fileExists(atPath: keyFile.path) {
        let data = try Data(contentsOf: keyFile)
        if data.count == 32 {
            return SymmetricKey(data: data)
        }
    }
    var bytes = [UInt8](repeating: 0, count: 32)
    try checkKeychain(SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes))
    let keyData = Data(bytes)
    let staging = directory.appendingPathComponent(".vault.key.\(UUID().uuidString)")
    defer { try? files.removeItem(at: staging) }
    try keyData.write(to: staging, options: .atomic)
    try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: staging.path)
    _ = try? files.replaceItemAt(keyFile, withItemAt: staging)
    if !files.fileExists(atPath: keyFile.path) {
        try keyData.write(to: keyFile, options: .atomic)
        try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyFile.path)
    }
    return SymmetricKey(data: keyData)
}

private func loadVaultMap() throws -> (directory: URL, key: SymmetricKey, entries: [String: Data]) {
    let files = FileManager.default
    let directory = try vaultDirectory()
    let key = try vaultSymmetricKey(in: directory)
    let vaultFile = directory.appendingPathComponent("credentials.vault")
    guard files.fileExists(atPath: vaultFile.path) else {
        return (directory, key, [:])
    }
    let sealed = try Data(contentsOf: vaultFile)
    guard !sealed.isEmpty else {
        return (directory, key, [:])
    }
    let box = try AES.GCM.SealedBox(combined: sealed)
    let plain = try AES.GCM.open(box, using: key, authenticating: Data("IPGO vault format 1".utf8))
    let encoded = try JSONDecoder().decode([String: String].self, from: plain)
    var entries: [String: Data] = [:]
    for (k, b64) in encoded {
        if let raw = Data(base64Encoded: b64) {
            entries[k] = raw
        }
    }
    return (directory, key, entries)
}

private func saveVaultMap(_ entries: [String: Data], directory: URL, key: SymmetricKey) throws {
    let files = FileManager.default
    var encoded: [String: String] = [:]
    for (k, raw) in entries {
        encoded[k] = raw.base64EncodedString()
    }
    let plain = try JSONEncoder().encode(encoded)
    let box = try AES.GCM.seal(plain, using: key, authenticating: Data("IPGO vault format 1".utf8))
    guard let combined = box.combined else { throw CocoaError(.fileWriteUnknown) }
    let vaultFile = directory.appendingPathComponent("credentials.vault")
    let staging = directory.appendingPathComponent(".vault.\(UUID().uuidString)")
    defer { try? files.removeItem(at: staging) }
    try combined.write(to: staging, options: .atomic)
    try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: staging.path)
    if files.fileExists(atPath: vaultFile.path) {
        _ = try files.replaceItemAt(vaultFile, withItemAt: staging)
    } else {
        try files.moveItem(at: staging, to: vaultFile)
    }
}

private func manageCredentials(_ args: [String]) throws {
    guard args.count >= 3 else {
        throw CocoaError(.validationMissingMandatoryProperty)
    }
    var service = "local.ipgo.auditor.google-credentials"
    if args[2] == "purge" {
        guard (3...4).contains(args.count) else {
            throw CocoaError(.validationMissingMandatoryProperty)
        }
        if args.count == 4 {
            guard let ledger = UUID(uuidString: args[3]) else {
                throw CocoaError(.validationMissingMandatoryProperty)
            }
            service += "." + ledger.uuidString.lowercased()
        }
        var vault = try loadVaultMap()
        let prefix = service + "|"
        let before = vault.entries.count
        vault.entries = vault.entries.filter { !$0.key.hasPrefix(prefix) }
        if vault.entries.count != before {
            try saveVaultMap(vault.entries, directory: vault.directory, key: vault.key)
        }
        let serviceQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        while true {
            let status = SecItemDelete(serviceQuery as CFDictionary)
            if status == errSecItemNotFound {
                return
            }
            if status != errSecSuccess {
                return
            }
        }
    }
    guard (4...5).contains(args.count) else {
        throw CocoaError(.validationMissingMandatoryProperty)
    }
    let accountKey: String
    if let window = Int(args[3]), (1...99999).contains(window) {
        accountKey = "window-\(window)"
    } else if args[3].hasPrefix("win-"),
              let recordUUID = UUID(uuidString: String(args[3].dropFirst(4))) {
        accountKey = "win-\(recordUUID.uuidString.lowercased())"
    } else if args[3].hasPrefix("rg-"),
              let recordUUID = UUID(uuidString: String(args[3].dropFirst(3))) {
        accountKey = "retired-google-\(recordUUID.uuidString.lowercased())"
    } else {
        throw CocoaError(.validationMissingMandatoryProperty)
    }
    if args.count == 5 {
        guard let ledger = UUID(uuidString: args[4]) else {
            throw CocoaError(.validationMissingMandatoryProperty)
        }
        service += "." + ledger.uuidString.lowercased()
    }
    let vaultKey = "\(service)|\(accountKey)"
    var vault = try loadVaultMap()
    switch args[2] {
    case "read":
        if let data = vault.entries[vaultKey] {
            FileHandle.standardOutput.write(data)
            return
        }
        // One-time silent fallback for legacy items previously stored in macOS Keychain
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: accountKey,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var value: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &value)
        if status == errSecSuccess, let data = value as? Data {
            vault.entries[vaultKey] = data
            try? saveVaultMap(vault.entries, directory: vault.directory, key: vault.key)
            FileHandle.standardOutput.write(data)
        } else {
            FileHandle.standardOutput.write(Data("{}".utf8))
        }
    case "write":
        let data = FileHandle.standardInput.readDataToEndOfFile()
        let credentials = try JSONDecoder().decode(GoogleCredentials.self, from: data)
        if credentials.isEmpty {
            vault.entries.removeValue(forKey: vaultKey)
            try saveVaultMap(vault.entries, directory: vault.directory, key: vault.key)
            return
        }
        vault.entries[vaultKey] = data
        try saveVaultMap(vault.entries, directory: vault.directory, key: vault.key)
    default:
        throw CocoaError(.validationMissingMandatoryProperty)
    }
}

private struct BackupRequest: Decodable {
    let passphrase: String
    let contents: Data
}

private struct BackupEnvelope: Codable {
    let version: Int
    let salt: Data
    let ciphertext: Data
}

private func backupKey(_ passphrase: String, salt: Data) throws -> SymmetricKey {
    let password = Array(passphrase.utf8CString)
    var bytes = [UInt8](repeating: 0, count: 32)
    let status = salt.withUnsafeBytes { saltBytes in
        CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), password, password.count - 1,
                            saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 600_000, &bytes, bytes.count)
    }
    guard status == kCCSuccess else { throw CocoaError(.fileReadCorruptFile) }
    return SymmetricKey(data: bytes)
}

private func manageBackup(_ args: [String]) throws {
    guard args.count == 3 else { throw CocoaError(.validationMissingMandatoryProperty) }
    let data = FileHandle.standardInput.readDataToEndOfFile()
    let request = try JSONDecoder().decode(BackupRequest.self, from: data)
    let authenticated = Data("IPGO backup format 1".utf8)
    let output: Data
    switch args[2] {
    case "seal":
        var bytes = [UInt8](repeating: 0, count: 16)
        try checkKeychain(SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes))
        let salt = Data(bytes)
        let key = try backupKey(request.passphrase, salt: salt)
        let box = try AES.GCM.seal(request.contents, using: key, authenticating: authenticated)
        guard let ciphertext = box.combined else { throw CocoaError(.fileWriteUnknown) }
        output = try JSONEncoder().encode(BackupEnvelope(version: 1, salt: salt, ciphertext: ciphertext))
    case "open":
        let envelope = try JSONDecoder().decode(BackupEnvelope.self, from: request.contents)
        guard envelope.version == 1 && envelope.salt.count == 16 else { throw CocoaError(.fileReadCorruptFile) }
        let key = try backupKey(request.passphrase, salt: envelope.salt)
        let box = try AES.GCM.SealedBox(combined: envelope.ciphertext)
        output = try AES.GCM.open(box, using: key, authenticating: authenticated)
    default:
        throw CocoaError(.validationMissingMandatoryProperty)
    }
    FileHandle.standardOutput.write(output)
}

final class Launcher: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
    private let files = FileManager.default
    private let statusLabel = NSTextField(wrappingLabelWithString: "正在启动本地服务…")
    private let addressLabel = NSTextField(labelWithString: "")
    private let homeButton = NSButton(title: "打开工作窗口", target: nil, action: nil)
    private let archiveButton = NSButton(title: "打开存档", target: nil, action: nil)
    private let logButton = NSButton(title: "查看启动日志", target: nil, action: nil)
    private var window: NSWindow?
    private var startupContent: NSView?
    private var webView: WKWebView?
    private var server: Process?
    private var serverInputPipe: Pipe?
    private var timer: Timer?
    private var readyFile: URL?
    private var logFile: URL?
    private var address: URL?
    private var startupDeadline: Date?

    func applicationDidFinishLaunching(_ notification: Notification) {
        installMenu()
        showWindow()
        do {
            try launchServer()
        } catch {
            showFailure(error.localizedDescription)
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        window?.makeKeyAndOrderFront(nil)
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        timer?.invalidate()
        removeReadyFile()
        try? serverInputPipe?.fileHandleForWriting.close()
        serverInputPipe = nil
        if let server, server.isRunning {
            server.terminate()
        }
    }

    @objc private func openHome() {
        if let address {
            showPage(address)
        }
    }

    @objc private func openArchive() {
        if let address {
            showPage(address.appendingPathComponent("archive"))
        }
    }

    @objc private func openLog() {
        if let logFile {
            NSWorkspace.shared.open(logFile)
        }
    }

    private func installMenu() {
        let menu = NSMenu()
        let appItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "打开工作窗口", action: #selector(openHome), keyEquivalent: "o").target = self
        appMenu.addItem(withTitle: "打开存档", action: #selector(openArchive), keyEquivalent: "").target = self
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 ipgo", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        menu.addItem(appItem)
        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "剪切", action: #selector(NSTextView.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "复制", action: #selector(NSTextView.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSTextView.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSTextView.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu
        menu.addItem(editItem)
        NSApp.mainMenu = menu
    }

    private func showWindow() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 455, height: 180),
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.title = "ipgo"
        window.isReleasedWhenClosed = false
        let title = NSTextField(labelWithString: "ipgo")
        title.font = .systemFont(ofSize: 24, weight: .bold)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.maximumNumberOfLines = 3
        addressLabel.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        addressLabel.isSelectable = true
        homeButton.target = self
        homeButton.action = #selector(openHome)
        homeButton.isEnabled = false
        homeButton.keyEquivalent = "\r"
        archiveButton.target = self
        archiveButton.action = #selector(openArchive)
        archiveButton.isEnabled = false
        logButton.target = self
        logButton.action = #selector(openLog)
        logButton.isEnabled = false
        let buttons = NSStackView(views: [homeButton, archiveButton, logButton])
        buttons.spacing = 8
        let stack = NSStackView(views: [title, statusLabel, addressLabel, buttons])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.translatesAutoresizingMaskIntoConstraints = false
        if let content = window.contentView {
            content.addSubview(stack)
            NSLayoutConstraint.activate([
                stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 22),
                stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -22),
                stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 19),
            ])
        }
        window.center()
        window.makeKeyAndOrderFront(nil)
        self.window = window
        startupContent = window.contentView
        NSApp.activate(ignoringOtherApps: true)
    }

    private func showPage(_ url: URL) {
        guard let window else { return }
        if webView == nil {
            let configuration = WKWebViewConfiguration()
            configuration.websiteDataStore = .nonPersistent()
            let view = WKWebView(frame: .zero, configuration: configuration)
            view.navigationDelegate = self
            view.uiDelegate = self
            webView = view
            window.styleMask.insert(.resizable)
            window.contentView = view
            window.minSize = NSSize(width: 570, height: 380)
            let screen = window.screen ?? NSScreen.main
            let bounds = screen?.visibleFrame.size ?? NSSize(width: 1300, height: 840)
            window.setContentSize(NSSize(width: min(1320, bounds.width - 48), height: min(860, bounds.height - 64)))
            window.center()
        }
        webView?.load(URLRequest(url: url))
        window.makeKeyAndOrderFront(nil)
    }

    private func isLocalPage(_ url: URL) -> Bool {
        url.scheme == "http" && url.host == "127.0.0.1" && url.port == address?.port
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if let title = webView.title, !title.isEmpty {
            window?.title = title
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url else { decisionHandler(.cancel); return }
        if action.shouldPerformDownload, let address,
           isLocalPage(url) || url.absoluteString.hasPrefix("blob:\(address.absoluteString)/") {
            decisionHandler(.download)
        } else if isLocalPage(url) {
            if action.targetFrame == nil {
                webView.load(action.request)
                decisionHandler(.cancel)
            } else {
                decisionHandler(.allow)
            }
        } else {
            if (action.navigationType == .linkActivated || action.targetFrame == nil) && url.scheme == "https" {
                NSWorkspace.shared.open(url)
            }
            decisionHandler(.cancel)
        }
    }

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if let url = navigationAction.request.url, url.scheme == "https" {
            NSWorkspace.shared.open(url)
        }
        return nil
    }

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
        download.delegate = self
    }

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse,
                  suggestedFilename: String, completionHandler: @escaping (URL?) -> Void) {
        guard let window else { completionHandler(nil); return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedFilename
        panel.beginSheetModal(for: window) { answer in
            completionHandler(answer == .OK ? panel.url : nil)
        }
    }

    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        let nsError = error as NSError
        if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled {
            return
        }
        guard let window else { return }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "文件导出失败"
        alert.informativeText = error.localizedDescription
        alert.addButton(withTitle: "知道了")
        alert.beginSheetModal(for: window)
    }

    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
        guard let window else { completionHandler(nil); return }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = parameters.allowsDirectories
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.beginSheetModal(for: window) { answer in
            completionHandler(answer == .OK ? panel.urls : nil)
        }
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        guard let window else { completionHandler(false); return }
        let alert = NSAlert()
        alert.messageText = message
        alert.addButton(withTitle: "确认")
        alert.addButton(withTitle: "取消")
        alert.beginSheetModal(for: window) { answer in
            completionHandler(answer == .alertFirstButtonReturn)
        }
    }

    private func dataLocation() throws -> URL {
        if let customPath = ProcessInfo.processInfo.environment["IP_AUDITOR_DATA_FILE"], !customPath.isEmpty {
            return URL(fileURLWithPath: customPath)
        }
        let support = try files.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        let directory = support.appendingPathComponent("IP 验收台", isDirectory: true)
        try files.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let ledger = directory.appendingPathComponent("matrix_nodes.json")
        let index = directory.appendingPathComponent("matrix_nodes.ledgers.json")
        if !files.fileExists(atPath: ledger.path) && !files.fileExists(atPath: index.path) {
            let nearby = Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("matrix_nodes.json")
            let previous = files.homeDirectoryForCurrentUser.appendingPathComponent("Documents/ipgo/matrix_nodes.json")
            if let source = [nearby, previous].first(where: { files.fileExists(atPath: $0.path) }) {
                let staging = directory.appendingPathComponent(".migration-\(UUID().uuidString)")
                defer { try? files.removeItem(at: staging) }
                try files.copyItem(at: source, to: staging)
                try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: staging.path)
                try files.moveItem(at: staging, to: ledger)
            }
        }
        return ledger
    }

    private func launchServer() throws {
        let ledger = try dataLocation()
        let directory = ledger.deletingLastPathComponent()
        try files.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let readyFile = directory.appendingPathComponent("startup-\(UUID().uuidString).url")
        let logFile = directory.appendingPathComponent("server.log")
        self.readyFile = readyFile
        self.logFile = logFile
        if let attrs = try? files.attributesOfItem(atPath: logFile.path),
           let size = attrs[.size] as? NSNumber, size.int64Value > 5_000_000 {
            let rotated = directory.appendingPathComponent("server.log.1")
            try? files.removeItem(at: rotated)
            try? files.moveItem(at: logFile, to: rotated)
        }
        if !files.fileExists(atPath: logFile.path) {
            files.createFile(atPath: logFile.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        let log = try FileHandle(forWritingTo: logFile)
        try log.seekToEnd()
        defer { try? log.close() }
        logButton.isEnabled = true

        guard let resources = Bundle.main.resourceURL else {
            throw CocoaError(.fileNoSuchFile)
        }
        let process = Process()
        let inputPipe = Pipe()
        process.executableURL = resources.appendingPathComponent("backend/ip-auditor-server")
        process.arguments = ["--port", "8899", "--ready-file", readyFile.path]
        var env = ProcessInfo.processInfo.environment
        env["IP_AUDITOR_DATA_FILE"] = ledger.path
        env["IP_AUDITOR_KEYCHAIN_HELPER"] = Bundle.main.executableURL?.path
        env["PLAYWRIGHT_BROWSERS_PATH"] = resources.appendingPathComponent("browsers", isDirectory: true).path
        if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String, !version.isEmpty {
            env["IP_AUDITOR_VERSION"] = version
        }
        process.environment = env
        process.standardInput = inputPipe
        process.standardOutput = log
        process.standardError = log
        process.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                self?.serverDidExit()
            }
        }
        try process.run()
        server = process
        serverInputPipe = inputPipe
        startupDeadline = Date().addingTimeInterval(25)
        timer = Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { [weak self] _ in
            self?.checkReady()
        }
    }

    private func checkReady() {
        if let readyFile,
           let text = try? String(contentsOf: readyFile, encoding: .ascii),
           let url = URL(string: text),
           url.scheme == "http", url.host == "127.0.0.1", url.port != nil {
            timer?.invalidate()
            removeReadyFile()
            address = url
            addressLabel.stringValue = url.absoluteString
            statusLabel.stringValue = "本地服务已启动。台账保存在这台 Mac。"
            homeButton.isEnabled = true
            archiveButton.isEnabled = true
            openHome()
        } else if let startupDeadline, Date() > startupDeadline {
            if let server, server.isRunning {
                server.terminate()
            }
            showFailure("本地服务启动超时，请查看启动日志。")
        }
    }

    private func removeReadyFile() {
        if let readyFile {
            try? files.removeItem(at: readyFile)
            self.readyFile = nil
        }
    }

    private func serverDidExit() {
        if timer?.isValid == true || address != nil {
            showFailure("本地服务已退出，请查看启动日志。")
        }
    }

    private func showFailure(_ message: String) {
        timer?.invalidate()
        removeReadyFile()
        if webView != nil {
            window?.contentView = startupContent
            window?.styleMask.remove(.resizable)
            window?.setContentSize(NSSize(width: 455, height: 180))
            window?.center()
            webView = nil
        }
        statusLabel.stringValue = message
        address = nil
        addressLabel.stringValue = ""
        homeButton.isEnabled = false
        archiveButton.isEnabled = false
    }
}

if let command = CommandLine.arguments.dropFirst().first, ["--window-credentials", "--backup-crypto"].contains(command) {
    do {
        if command == "--window-credentials" {
            try manageCredentials(CommandLine.arguments)
        } else {
            try manageBackup(CommandLine.arguments)
        }
        exit(0)
    } catch {
        exit(1)
    }
}

let app = NSApplication.shared
let launcher = Launcher()
app.setActivationPolicy(.regular)
app.delegate = launcher
app.run()
