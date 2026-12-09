import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import SignerHostCore
import SignerContracts

public enum RegistryHTTPMethod: String { case get = "GET", post = "POST" }
public struct RegistryHTTPResponse {
    public let status: Int
    public let body: Data
    public init(status: Int, body: Data) { self.status = status; self.body = body }
}
public protocol RegistryHTTP: AnyObject {
    func request(path: String, method: RegistryHTTPMethod, body: Data?) async throws -> RegistryHTTPResponse
}
public enum RegistryHTTPPolicy {
    public static let origin = "https://api.zipviz.ai"
    public static let maxResponseBytes = 256 * 1024
    public static func challengeDisposition(authenticationMethod: String) -> URLSession.AuthChallengeDisposition {
        authenticationMethod == NSURLAuthenticationMethodServerTrust ? .performDefaultHandling : .cancelAuthenticationChallenge
    }
    private static func matches(_ value: String, _ pattern: String) -> Bool {
        guard let range = value.range(of: pattern, options: .regularExpression) else { return false }
        return range == (value.startIndex..<value.endIndex)
    }
    /// ELU-1252: the registry's own name pattern for Nostr links (zipviz-api src/nostr/link-authority.js).
    static let nostrDomain = "[a-z0-9][a-z0-9-]{0,19}\\.(?:[a-z0-9][a-z0-9-]{0,19}\\.)?viz"
    public static func nostrLinkDomain(_ value: String) -> Bool { matches(value, "^" + nostrDomain + "$") }
    public static func request(path: String, method: RegistryHTTPMethod, body: Data?) throws -> URLRequest {
        let uuid = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
        let agent = "^/v1/agent/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\\.viz$"
        // ELU-1252: the Nostr link routes. The challenge is the only route with a
        // query, and only exactly purpose=link or purpose=revoke.
        let nostr = "^/v1/agent/" + nostrDomain + "/links/nostr"
        let nostrChallenge = nostr + "/[0-9a-f]{64}/challenge\\?purpose=(?:link|revoke)$"
        let nostrSubmit = matches(path, nostr + "$") || matches(path, nostr + "/[0-9a-f]{64}/revoke$")
        let allowed: Bool
        switch method {
        case .get:
            allowed = body == nil && (matches(path, agent) ||
                matches(path, "^/v1/signup/" + uuid + "$") || matches(path, nostrChallenge))
        case .post:
            allowed = ["/v1/check/challenge", "/v1/check/verify", "/v1/signup/start"].contains(path) ||
                matches(path, "^/v1/signup/" + uuid + "/cancel$") || nostrSubmit
        }
        let maxBody = method == .post && nostrSubmit ? NostrLinkContract.maxConsentBytes : 4096
        let queryAllowed = method == .get && matches(path, nostrChallenge)
        guard allowed, path.utf8.count <= 512, (body?.count ?? 0) <= maxBody,
              let url = URL(string: origin + path), url.scheme == "https", url.host == "api.zipviz.ai",
              url.user == nil, url.password == nil, url.fragment == nil,
              queryAllowed ? (url.query == "purpose=link" || url.query == "purpose=revoke") : url.query == nil
        else { throw HostFailure.protocolViolation }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 10)
        request.httpMethod = method.rawValue
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        return request
    }
}

/// Native fixed-origin transport: bounded streaming, default system TLS trust,
/// no redirects, shared cookie store, caller-supplied origin or proxy settings.
public final class NativeRegistryTransport: NSObject, RegistryHTTP, URLSessionDataDelegate, @unchecked Sendable {
    private final class Pending {
        let continuation: CheckedContinuation<RegistryHTTPResponse, Error>
        var status: Int?
        var data = Data()
        init(_ continuation: CheckedContinuation<RegistryHTTPResponse, Error>) { self.continuation = continuation }
    }
    private final class Cancellation: @unchecked Sendable {
        private let lock = NSLock()
        private var task: URLSessionTask?
        private var cancelled = false
        func install(_ task: URLSessionTask) { lock.lock(); self.task = task; let stop = cancelled; lock.unlock(); if stop { task.cancel() } }
        func cancel() { lock.lock(); cancelled = true; let task = task; lock.unlock(); task?.cancel() }
    }
    private let lock = NSLock()
    private var pending: [Int: Pending] = [:]
    // Initialized once before publication: concurrent first requests must share
    // one session and its task-identifier namespace for the pending dictionary.
    private var session: URLSession!
    public override init() {
        super.init()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.httpShouldSetCookies = false
        configuration.connectionProxyDictionary = [:]
        configuration.timeoutIntervalForRequest = 10
        configuration.timeoutIntervalForResource = 15
        session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }
    public func request(path: String, method: RegistryHTTPMethod, body: Data?) async throws -> RegistryHTTPResponse {
        let request = try RegistryHTTPPolicy.request(path: path, method: method, body: body)
        let cancellation = Cancellation()
        return try await withTaskCancellationHandler(operation: {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                let task = session.dataTask(with: request)
                lock.lock(); pending[task.taskIdentifier] = Pending(continuation); lock.unlock()
                cancellation.install(task)
                task.resume()
            }
        }, onCancel: { cancellation.cancel() })
    }
    public func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                           completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(RegistryHTTPPolicy.challengeDisposition(authenticationMethod: challenge.protectionSpace.authenticationMethod), nil)
    }
    public func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                           completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(RegistryHTTPPolicy.challengeDisposition(authenticationMethod: challenge.protectionSpace.authenticationMethod), nil)
    }
    public func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                           newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
    public func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                           completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let response = response as? HTTPURLResponse, response.url?.scheme == "https", response.url?.host == "api.zipviz.ai",
              response.expectedContentLength <= Int64(RegistryHTTPPolicy.maxResponseBytes) else {
            finish(dataTask.taskIdentifier, result: .failure(HostFailure.protocolViolation))
            completionHandler(.cancel); return
        }
        lock.lock(); pending[dataTask.taskIdentifier]?.status = response.statusCode; lock.unlock()
        completionHandler(.allow)
    }
    public func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        guard let item = pending[dataTask.taskIdentifier] else { lock.unlock(); return }
        guard item.data.count <= RegistryHTTPPolicy.maxResponseBytes - data.count else {
            lock.unlock(); finish(dataTask.taskIdentifier, result: .failure(HostFailure.protocolViolation)); dataTask.cancel(); return
        }
        item.data.append(data); lock.unlock()
    }
    public func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock(); let item = pending[task.taskIdentifier]; lock.unlock()
        guard let item else { return }
        if let error = error as? URLError {
            finish(task.taskIdentifier, result: .failure(error.code == .cancelled ? HostFailure.cancelled : HostFailure.unavailable))
        } else if error != nil {
            finish(task.taskIdentifier, result: .failure(HostFailure.unavailable))
        } else if let status = item.status {
            finish(task.taskIdentifier, result: .success(RegistryHTTPResponse(status: status, body: item.data)))
        } else { finish(task.taskIdentifier, result: .failure(HostFailure.protocolViolation)) }
    }
    private func finish(_ id: Int, result: Result<RegistryHTTPResponse, Error>) {
        lock.lock(); let item = pending.removeValue(forKey: id); lock.unlock()
        item?.continuation.resume(with: result)
    }
    public func cancelAll() { session.invalidateAndCancel() }
}
