import Foundation
import OpenLXSSHCore
import OpenLXSSHFiles
import OpenLXSSHSecurity
import OpenLXSSHTrust

struct FilesRequest: Equatable, Sendable {
    let id: UUID
    let generation: UInt64
    let host: HostConfiguration

    /// A request keeps the display snapshot for prompts and diagnostics, but its
    /// authorization identity deliberately excludes mutable presentation metadata.
    /// This lets a repository refresh name/folder/favorite/history without
    /// invalidating an in-flight request or prepared authentication plan.
    static func == (lhs: FilesRequest, rhs: FilesRequest) -> Bool {
        lhs.id == rhs.id && lhs.generation == rhs.generation
            && lhs.host.id == rhs.host.id
            && lhs.host.connectionIdentity == rhs.host.connectionIdentity
    }
}
enum FilesInitialSecret: Sendable {
    case manual(OpenLXSSHSecurity.SecretBytes)
    case saved
    case configuredCredential(UUID)
}
struct FilesConnectInput: Sendable {
    let primary: FilesInitialSecret
    let keyboardOnly: Bool
    init(primary: FilesInitialSecret, keyboardOnly: Bool = false) { self.primary = primary; self.keyboardOnly = keyboardOnly }
}

struct FilesKeyboardChallenge: Sendable {
    let name: Data
    let instruction: Data
    let prompts: [(bytes: Data, echo: Bool)]
}
typealias FilesKeyboardHandler = @Sendable (FilesKeyboardChallenge, ChallengeReply<[Data]>) -> Void

protocol FilesConnecting: Sendable {
    func connect(request: FilesRequest, input: FilesConnectInput, token: CancellationToken,
                 trust: @escaping FileHostTrustHandler, keyboard: @escaping FilesKeyboardHandler,
                 isCurrent: @escaping @Sendable () async -> Bool) async throws -> any RemoteFileService
}

/// Metadata only: binds prepared memory material to the exact request and authorization actually used.
/// Deliberately not Codable and contains no key bytes, passphrase or password.
fileprivate struct FilesAuthenticationAuthorization: Sendable {
    let request: FilesRequest
    let key: ManagedKeyReference?
    let credential: OpenLXSSHCore.CredentialReference?
}
struct FilesAuthenticationPlan: Sendable {
    let connection: SSHConnection
    let methods: [FileAuthentication]
    fileprivate let authorization: FilesAuthenticationAuthorization
}

actor LibSSH2FilesConnector: FilesConnecting {
    let repository: any AppRepositoryProtocol
    let security: SecurityCoordinator
    let environment: SessionEnvironment
    init(repository: any AppRepositoryProtocol, security: SecurityCoordinator, environment: SessionEnvironment) {
        self.repository = repository; self.security = security; self.environment = environment
    }
    func connect(request: FilesRequest, input: FilesConnectInput, token: CancellationToken,
                 trust: @escaping FileHostTrustHandler, keyboard: @escaping FilesKeyboardHandler,
                 isCurrent: @escaping @Sendable () async -> Bool) async throws -> any RemoteFileService {
        let plan = try await prepareAuthentication(request: request, input: input, token: token, keyboard: keyboard, isCurrent: isCurrent)
        let store = try await environment.sharedTrustStore()
        try await validatePreparedPlan(plan, request: request, token: token, isCurrent: isCurrent)
        return try await LibSSH2FileService.connect(configuration: plan.connection, authentication: plan.methods,
            trustStore: store, trustHandler: trust, connectionTimeout: 10, operationTimeout: 120, token: token)
    }
    /// The production TCP path uses this same memory-only plan; tests stop here.
    /// It has no Codable/logging/export route and never accepts an arbitrary FD.
    func prepareAuthentication(request: FilesRequest, input: FilesConnectInput, token: CancellationToken,
                               keyboard: @escaping FilesKeyboardHandler,
                               isCurrent: @escaping @Sendable () async -> Bool) async throws -> FilesAuthenticationPlan {
        let metadata = try await validate(request, token: token, isCurrent: isCurrent)
        let host = request.host
        let connection = SSHConnection(
            host: HostIdentity(address: try HostAddress(host.address), port: try SSHPort(host.port)),
            user: try SSHUser(host.username)
        )
        let usedKey: ManagedKeyReference?
        if !input.keyboardOnly && host.authentication.needsKey {
            guard let id = host.keyRef, let key = metadata.keys.first(where: { $0.id == id }) else {
                throw FileServiceError(.cancelled, operation: "key-authorization-changed")
            }
            usedKey = key
        } else {
            usedKey = nil
        }

        var usedCredential: OpenLXSSHCore.CredentialReference?
        var authentication: [FileAuthentication] = []
        if !input.keyboardOnly {
            if let usedKey {
                let material = try await security.keyAuthenticationMaterial(host: host, expectedKey: usedKey)
                try await ensureActive(token: token, isCurrent: isCurrent, operation: "stale-files-material")
                let phrase = try await initialSecret(
                    input.primary,
                    request: request,
                    metadata: metadata,
                    key: usedKey,
                    privateKey: true,
                    token: token,
                    isCurrent: isCurrent
                )
                usedCredential = phrase.credential
                if material.encrypted, phrase.secret.withUnsafeBytes({ $0.isEmpty }) {
                    throw FileServiceError(.authentication, operation: "key-passphrase-required")
                }
                authentication.append(.publicKey(
                    publicKey: nil,
                    privateKey: material.bytes.withUnsafeBytes { Data($0) },
                    passphrase: phrase.secret.withUnsafeBytes { Data($0) }
                ))
            } else {
                let password = try await initialSecret(
                    input.primary,
                    request: request,
                    metadata: metadata,
                    key: nil,
                    privateKey: false,
                    token: token,
                    isCurrent: isCurrent
                )
                usedCredential = password.credential
                authentication.append(.password(password.secret.withUnsafeBytes { Data($0) }))
            }
        }
        // Legacy storage values preserve IDs/authorization, but both selected primaries
        // support a separate, always-manual KI method on this same connection.
        if !authentication.isEmpty || input.keyboardOnly {
            authentication.append(.keyboardInteractive { challenge, reply in
                keyboard(FilesKeyboardChallenge(
                    name: challenge.name,
                    instruction: challenge.instruction,
                    prompts: challenge.prompts.map { ($0.bytes, $0.echo) }
                ), reply)
            })
        }
        let plan = FilesAuthenticationPlan(
            connection: connection,
            methods: authentication,
            authorization: FilesAuthenticationAuthorization(request: request, key: usedKey, credential: usedCredential)
        )
        try await validatePreparedPlan(plan, request: request, token: token, isCurrent: isCurrent)
        return plan
    }

    /// Shared production pre-TCP seam. Regression tests stop here without opening a socket.
    func validatePreparedPlan(_ plan: FilesAuthenticationPlan, request: FilesRequest, token: CancellationToken,
                              isCurrent: @escaping @Sendable () async -> Bool) async throws {
        try token.check()
        guard plan.authorization.request == request else {
            throw FileServiceError(.cancelled, operation: "prepared-plan-request-changed")
        }
        let metadata = try await validate(request, token: token, isCurrent: isCurrent)
        try validateAuthorization(plan.authorization, metadata: metadata)
    }

    private func ensureActive(token: CancellationToken,
                              isCurrent: @escaping @Sendable () async -> Bool,
                              operation: String) async throws {
        try token.check()
        guard await isCurrent() else { throw FileServiceError(.cancelled, operation: operation) }
        try token.check()
    }

    @discardableResult private func validate(_ request: FilesRequest, token: CancellationToken,
                                             isCurrent: @escaping @Sendable () async -> Bool) async throws -> SecurityMetadata {
        try await ensureActive(token: token, isCurrent: isCurrent, operation: "stale-files-request")
        let metadata = try await repository.securityMetadata()
        try await ensureActive(token: token, isCurrent: isCurrent, operation: "host-authorization-changed")
        guard metadata.hosts.contains(where: { $0.matchesConnection(of: request.host) }) else {
            throw FileServiceError(.cancelled, operation: "host-authorization-changed")
        }
        return metadata
    }

    private func validateAuthorization(_ authorization: FilesAuthenticationAuthorization, metadata: SecurityMetadata) throws {
        let host = authorization.request.host
        guard metadata.hosts.contains(where: { $0.matchesConnection(of: host) }) else {
            throw FileServiceError(.cancelled, operation: "host-authorization-changed")
        }
        if let key = authorization.key {
            guard host.authentication.needsKey, host.keyRef == key.id,
                  let currentKey = metadata.keys.first(where: { $0.id == key.id }),
                  currentKey.algorithm == key.algorithm else {
                throw FileServiceError(.cancelled, operation: "key-authorization-changed")
            }
        }
        if let credential = authorization.credential {
            let referenced: Bool
            switch credential.purpose {
            case .password:
                referenced = !host.authentication.needsKey && host.savePasswordAuthorized && host.credentialRef == credential.id
            case .privateKeyPassphrase:
                referenced = authorization.key?.passphraseCredentialRef == credential.id
                    && metadata.keys.first(where: { $0.id == host.keyRef })?.passphraseCredentialRef == credential.id
            }
            guard referenced, credential.isSavingAuthorized, metadata.credentials.contains(credential) else {
                throw FileServiceError(.cancelled, operation: "secret-authorization-changed")
            }
        }
    }

    private func initialSecret(_ source: FilesInitialSecret, request: FilesRequest, metadata: SecurityMetadata,
                               key: ManagedKeyReference?, privateKey: Bool, token: CancellationToken,
                               isCurrent: @escaping @Sendable () async -> Bool) async throws
        -> (secret: OpenLXSSHSecurity.SecretBytes, credential: OpenLXSSHCore.CredentialReference?) {
        try await ensureActive(token: token, isCurrent: isCurrent, operation: "stale-secret-authorization")
        switch source {
        case .manual(let secret):
            return (secret, nil)
        case .saved, .configuredCredential:
            let host = request.host
            let ref: UUID
            let kind: OpenLXSSHSecurity.CredentialReference.Kind
            let purpose: OpenLXSSHCore.CredentialPurpose
            if privateKey {
                guard let key, host.keyRef == key.id,
                      metadata.keys.contains(where: { $0.authenticationIdentity == key.authenticationIdentity }),
                      let value = key.passphraseCredentialRef else {
                    throw FileServiceError(.authentication, operation: "saved-passphrase-unavailable")
                }
                ref = value
                kind = .privateKeyPassphrase
                purpose = .privateKeyPassphrase
            } else {
                guard host.savePasswordAuthorized, let value = host.credentialRef else {
                    throw FileServiceError(.authentication, operation: "saved-password-not-authorized")
                }
                ref = value
                kind = .password
                purpose = .password
            }
            if case .configuredCredential(let displayedID) = source, displayedID != ref {
                throw FileServiceError(.cancelled, operation: "secret-authorization-changed")
            }
            guard let credential = metadata.credentials.first(where: { $0.id == ref && $0.purpose == purpose && $0.isSavingAuthorized }) else {
                throw FileServiceError(.authentication, operation: "saved-secret-not-authorized")
            }
            let result = await security.credentials.read(.init(id: ref, kind: kind))
            try await ensureActive(token: token, isCurrent: isCurrent, operation: "stale-secret-answer")
            guard case .available(let secret) = result else {
                throw FileServiceError(.authentication, operation: "saved-secret-unavailable")
            }
            return (secret, credential)
        }
    }
}

enum FileDisplay {
    /// Display only; the original RemotePath/FileName remains the operation identity.
    static func bytes(_ bytes: Data) -> String {
        if let value = String(data: bytes, encoding: .utf8) {
            return SafePrompt.display(value).replacingOccurrences(of: "\n", with: "\\n").replacingOccurrences(of: "\t", with: "\\t")
        }
        return bytes.map { String(format: "\\x%02X", $0) }.joined()
    }
    static func path(_ path: RemotePath) -> String { bytes(path.bytes) }
    static func name(_ name: FileName) -> String { bytes(name.bytes) }
    static func risk(_ risk: TransferRisk) -> String {
        switch risk {
        case .remotePathChecksAreNotAtomic(let path): "远端逐段 lstat 不是原子 no-follow；服务器仍可能改变树：" + self.path(path)
        case .overwriteIsAtomicButNotCompareAndSwap(let path): "覆盖虽尝试原子提交，但不是比较交换；最终复核后仍有竞争窗口：" + self.path(path)
        case .remoteFsyncUnavailable(let path): "远端无法确认 fsync 持久性：" + self.path(path)
        case .deletionChecksAreNotCompareAndSwap(let path): "删除前逐项核验不是比较交换；最终检查后仍可能变化：" + self.path(path)
        }
    }
}
extension AppIssue {
    static var invalidDirectoryPath: AppIssue {
        AppIssue(code: "files.invalidPath", message: "目录路径无效。可输入以 / 开头的绝对路径、相对于当前目录的路径，或以 ~/ 开头的路径。前往上级目录请使用上箭头。")
    }

    static func directoryRead(_ error: Error, path: RemotePath, localSide: Bool) -> AppIssue {
        guard let failure = error as? FileServiceError else { return files(error) }
        let location = localSide ? "本地" : "远端 SFTP"
        let requested = FileDisplay.path(path)
        let message: String
        switch failure.kind {
        case .notFound: message = "\(location)找不到目录 \(requested)。请核对路径和大小写。"
        case .permissionDenied: message = "没有权限读取\(location)目录 \(requested)。"
        case .symbolicLink: message = "\(location)路径 \(requested) 包含符号链接。请输入实际目录路径。"
        case .conflict: message = "\(location)路径 \(requested) 含有非目录项目。"
        default: return files(error)
        }
        let component = failure.path.flatMap { localSide || $0 == path ? nil : " 无法读取的路径段为 " + FileDisplay.path($0) + "。" } ?? ""
        return AppIssue(code: "files." + failure.kind.rawValue, message: message + component)
    }

    static func transferPreparation(_ error: Error) -> AppIssue {
        let issue = files(error)
        guard let failure = error as? FileServiceError else { return issue }
        let explanation: String
        switch failure.kind {
        case .symbolicLink where failure.operation == "manifest-link-outside-tree":
            explanation = "符号链接指向所选文件夹以外的位置，无法随文件夹传输。"
        case .symbolicLink where failure.operation == "manifest-link-unsafe-target":
            explanation = "无法确认符号链接的目标是所选文件夹内的安全相对路径。"
        case .symbolicLink: explanation = "传输准备遇到不支持的符号链接。"
        case .unsupported where failure.operation == "manifest-rejected-kind":
            explanation = "目录包含不支持传输的特殊文件（如命名管道、套接字或设备文件）。"
        case .resourceLimit where failure.operation == "manifest-preparation-budget":
            explanation = "传输清单缓存达到上限。请先在传输中心点击“清除已完成”，或分批传输。"
        case .resourceLimit where failure.operation.hasPrefix("manifest-"):
            explanation = "传输清单达到容量或数量限制（单次上限 10,000 项、32 层深度）。请分批传输。"
        case .raceDetected where failure.operation.hasPrefix("manifest-"):
            explanation = "准备传输期间文件夹内的文件或目录发生了变化。请确认无其他程序正在修改该目录后重试。"
        case .permissionDenied: explanation = "准备传输时没有权限访问所需的文件或目录。"
        case .notFound: explanation = "准备传输时找不到所需的文件或目录。"
        default: explanation = issue.message
        }
        let path = failure.path.map { " 涉及路径：" + FileDisplay.path($0) } ?? ""
        return AppIssue(code: issue.code, message: explanation + path)
    }

    static func files(_ error: Error) -> AppIssue {
        if let repository = error as? RepositoryError { return .sanitized(repository) }
        guard let typed = error as? FileServiceError else { return .security(error) }
        if typed.kind == .authentication, typed.operation == "key-passphrase-required" {
            return AppIssue(code: "files.keyPassphraseRequired", message: "此私钥已加密，请输入本次私钥口令后重新连接。")
        }
        if typed.kind == .timeout, typed.operation == "local-network-access" {
            return AppIssue(code: "files.localNetworkAccessRequired", message: "本地网络访问尚未获准。请在 macOS“系统设置 → 隐私与安全性 → 本地网络”检查此 App 的访问权限，然后手动连接；尚未进行 SSH 握手或认证。")
        }
        if typed.kind == .cancelled, typed.operation == "session-closed-after-operation-cancel" {
            return AppIssue(code: "files.cancelled", message: "文件操作已取消，此SFTP连接已关闭。可手动重新连接；不会自动重试认证或传输。")
        }
        if ["probe-directory-create-outcome-uncertain", "transfer-file-create-outcome-uncertain"].contains(typed.operation) {
            return AppIssue(code: "files." + typed.kind.rawValue,
                message: "连接在创建临时对象时中断；服务器可能已创建成功。所示临时路径需人工核实，App不会在后续连接中自动删除它；原有目标未被本次提交替换。")
        }
        if typed.operation == "symlink-probe-outcome-uncertain" || typed.operation == "symlink-probe-cleanup-unconfirmed" {
            return AppIssue(code: "files." + typed.kind.rawValue, message: "服务器上可能留有用于检查链接支持的临时链接。请核对详情中的临时路径。")
        }
        if typed.operation == "link-target-not-transferred" {
            return AppIssue(code: "files." + typed.kind.rawValue, message: "链接所需的文件或目录未传到预定位置，已停止创建此链接。")
        }
        if typed.operation == "files-transfer-review-busy" {
            return AppIssue(code: "files." + typed.kind.rawValue, message: "正在扫描准备另一批目录传输，请稍候完成后再试。")
        }
        if typed.operation == "stale-download-selection" {
            return AppIssue(code: "files." + typed.kind.rawValue, message: "所选远端项目已变化，请刷新目录后重新选择。")
        }
        if typed.operation == "manifest-overlapping-source-roots" {
            return AppIssue(code: "files." + typed.kind.rawValue, message: "同批传输中包含互相重叠的源目录，请勿同时选择父目录与子目录。")
        }
        if typed.operation == "manifest-plan-not-confirmable" {
            return AppIssue(code: "files." + typed.kind.rawValue, message: "目录传输准备计划已过期或不可用，请重新发起传输。")
        }
        if typed.operation == "automatic-name-limit" {
            return AppIssue(code: "files." + typed.kind.rawValue, message: "同名项目的自动重命名编号已达上限（1000），请先清理目标目录中的同名项。")
        }
        let message: String
        switch typed.kind {
        case .closed: message = "文件连接已关闭。请手动重新连接；不会自动触发认证。"
        case .cancelled: message = "文件操作已取消；已提交的文件变更不会被伪称回滚。"
        case .authentication: message = "SFTP 认证未完成，或已保存凭据不可用。请手动输入重试；不会猜测挑战或保存 OTP。"
        case .untrusted: message = "SFTP 主机身份未获信任或已变化，连接已拒绝。请独立核实后在可信主机管理处理。"
        case .conflict: message = "文件名已存在或类型冲突。可明确选择跳过、其他名称或经风险确认的覆盖。"
        case .symbolicLink: message = "符号链接被拒绝，不会进入或跟随。删除链接本身必须明确选择。"
        case .invalidPath: message = "路径或名称无效。名称不得为空、含斜杠、NUL、. 或 ..；操作始终保留原始字节。"
        case .needsCapabilityConfirmation: message = "无法确认服务器能安全提交此文件，已停止操作以保护原有文件。请查看失败详情或选择其他可写目录。"
        case .riskRejected: message = "所需风险未明确确认、确认已过期或范围已变化；未继续操作。"
        case .raceDetected: message = "文件或目录在计划后发生变化，已停止操作。请刷新并重新准备计划。"
        case .permissionDenied: message = "文件服务拒绝权限；请检查目标权限，不会自动提权。"
        case .timeout, .transport: message = "SFTP 连接或操作超时／断开。请手动重连；不会自动重试认证。"
        case .unsupported: message = "服务器或对象不支持此安全操作；不会回退到危险删除或非原子覆盖。"
        default: message = "文件操作未完成。请查看逐项结果并核对目标；不会解析系统详细错误或假称成功。"
        }
        return AppIssue(code: "files." + typed.kind.rawValue, message: message)
    }
}
