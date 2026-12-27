import Intents
import UIKit
import UniformTypeIdentifiers

/// The "FileShare" entry in the iOS share sheet.
///
/// Extensions run in their own process and cannot give the app a file it may
/// read later, so this copies the shared items into the App Group inbox
/// (`<group>/Inbox/<batch>/`), marks the batch ready and brings FileShare
/// forward with `fileshare://share`. The app moves the batch into its own
/// storage and opens the send sheet (see `share.rs`). When the user picked a
/// suggested contact, its key goes along in `.fileshare-share.json`.
@objc(ShareViewController)
final class ShareViewController: UIViewController {
    /// Read from Info.plist, where signing for a personal team rewrites it
    /// to the group it registered (`group.XTL-<team>.io.fileshare.mobile`).
    static let appGroup = Bundle.main.object(forInfoDictionaryKey: "FileShareAppGroup") as? String
        ?? "group.io.fileshare.mobile"

    private let label = UILabel()
    private var started = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        label.text = "Preparing files…"
        label.textAlignment = .center
        label.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            label.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard !started else { return }
        started = true
        Task { await stage() }
    }

    private func inbox() -> URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: Self.appGroup)?
            .appendingPathComponent("Inbox", isDirectory: true)
    }

    private func stage() async {
        guard let inbox = inbox() else {
            finish(error: "FileShare's shared storage is unavailable.")
            return
        }
        let batch = inbox.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: batch, withIntermediateDirectories: true)
        } catch {
            finish(error: error.localizedDescription)
            return
        }

        var (count, failed) = (0, 0)
        var texts: [String] = []
        let items = (extensionContext?.inputItems as? [NSExtensionItem]) ?? []
        for item in items {
            for provider in item.attachments ?? [] {
                if let type = fileType(of: provider) {
                    if await copyFile(from: provider, type: type, into: batch) { count += 1 } else { failed += 1 }
                } else if let text = await loadText(from: provider) {
                    texts.append(text)
                }
            }
        }
        if !texts.isEmpty {
            let file = uniqueURL(in: batch, name: "Shared text.txt")
            if (try? texts.joined(separator: "\n").write(to: file, atomically: true, encoding: .utf8)) != nil {
                count += 1
            } else {
                failed += 1
            }
        }
        guard count > 0 else {
            try? fm.removeItem(at: batch)
            finish(error: failed > 0 ? "This couldn't be read." : "Nothing here can be sent as a file.")
            return
        }

        var about: [String: Any] = ["failed": failed]
        // A contact suggested by the share sheet (donated by the app).
        if let intent = extensionContext?.intent as? INSendMessageIntent, let key = intent.conversationIdentifier {
            about["to"] = key
        }
        if let data = try? JSONSerialization.data(withJSONObject: about) {
            try? data.write(to: batch.appendingPathComponent(".fileshare-share.json"))
        }
        fm.createFile(atPath: batch.appendingPathComponent(".ready").path, contents: Data())

        openApp(URL(string: "fileshare://share")!)
        extensionContext?.completeRequest(returningItems: nil)
    }

    /// The type to load as a file, or nil for web links (sent as text).
    private func fileType(of provider: NSItemProvider) -> String? {
        let isLink = provider.hasItemConformingToTypeIdentifier(UTType.url.identifier)
            && !provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier)
        if isLink { return nil }
        // The most specific registered type keeps the file's extension.
        return provider.registeredTypeIdentifiers.first { id in
            UTType(id).map { $0.conforms(to: .data) || $0.conforms(to: .package) } ?? false
        }
    }

    /// Copy a file attachment into `dir`; true when it was copied.
    private func copyFile(from provider: NSItemProvider, type: String, into dir: URL) async -> Bool {
        let suggested = provider.suggestedName
        return await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
            _ = provider.loadFileRepresentation(forTypeIdentifier: type) { url, _ in
                guard let url else {
                    cont.resume(returning: false)
                    return
                }
                // The temporary file is deleted when this returns: copy it now.
                var name = url.lastPathComponent
                if let s = suggested, !s.isEmpty {
                    let ext = url.pathExtension
                    name = ext.isEmpty || s.hasSuffix(".\(ext)") ? s : "\(s).\(ext)"
                }
                let dest = self.uniqueURL(in: dir, name: name)
                let copied = (try? FileManager.default.copyItem(at: url, to: dest)) != nil
                // Not half of it.
                if !copied { try? FileManager.default.removeItem(at: dest) }
                cont.resume(returning: copied)
            }
        }
    }

    /// Web links and plain text become a text file.
    private func loadText(from provider: NSItemProvider) async -> String? {
        for type in [UTType.url, .plainText] where provider.hasItemConformingToTypeIdentifier(type.identifier) {
            let value = try? await provider.loadItem(forTypeIdentifier: type.identifier)
            if let url = value as? URL { return url.absoluteString }
            if let text = value as? String { return text }
        }
        return nil
    }

    private func uniqueURL(in dir: URL, name: String) -> URL {
        let clean = name.replacingOccurrences(of: "/", with: "_")
        var url = dir.appendingPathComponent(clean.isEmpty ? "shared" : clean)
        var n = 2
        let base = url.deletingPathExtension().lastPathComponent
        let ext = url.pathExtension
        while FileManager.default.fileExists(atPath: url.path) {
            url = dir.appendingPathComponent(ext.isEmpty ? "\(base) \(n)" : "\(base) \(n).\(ext)")
            n += 1
        }
        return url
    }

    /// Share extensions have no `UIApplication.shared`; the app object is
    /// still in the responder chain and opens our URL scheme.
    private func openApp(_ url: URL) {
        var responder: UIResponder? = self
        while let r = responder {
            if let app = r as? UIApplication {
                app.open(url, options: [:], completionHandler: nil)
                return
            }
            responder = r.next
        }
    }

    private func finish(error: String) {
        label.text = error
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            self.extensionContext?.cancelRequest(withError: NSError(
                domain: "io.fileshare.share", code: 1,
                userInfo: [NSLocalizedDescriptionKey: error]))
        }
    }
}
