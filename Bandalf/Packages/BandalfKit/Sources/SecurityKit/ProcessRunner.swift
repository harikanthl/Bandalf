// SPDX-License-Identifier: GPL-3.0-or-later
#if os(macOS)
import Foundation

public enum ToolError: Error, Sendable, CustomStringConvertible, Equatable {
    case notInstalled(tool: String, install: String)
    case timedOut(tool: String, seconds: Int)
    case failed(tool: String, status: Int32, stderr: String)
    case badOutput(tool: String, why: String)

    public var description: String {
        switch self {
        case .notInstalled(let tool, let install): "\(tool) isn't installed. \(install)"
        case .timedOut(let tool, let s): "\(tool) didn't finish within \(s)s."
        case .failed(let tool, let status, let err): "\(tool) exited with \(status): \(err.prefix(300))"
        case .badOutput(let tool, let why): "\(tool) produced output Bandalf couldn't read: \(why)"
        }
    }
}

/// Finds a tool binary. Order: bundled inside Bandalf.app (release builds) → Homebrew / standard install paths.
/// Apps launched from the Dock get a minimal PATH, so we never rely on PATH.
public enum ToolLocator {
    public static func find(_ name: String, extra: [String] = []) -> URL? {
        if let bundled = Bundle.main.url(forAuxiliaryExecutable: name) { return bundled }
        let candidates = ["/opt/homebrew/bin/\(name)", "/usr/local/bin/\(name)"] + extra
        return candidates.lazy.map(URL.init(fileURLWithPath:))
            .first { FileManager.default.isExecutableFile(atPath: $0.path) }
    }
}

/// Runs a tool to completion with a hard timeout. Output goes to temp files (never a pipe), so a tool that
/// prints megabytes can't deadlock us. No shell is involved: arguments are passed verbatim.
public enum ProcessRunner {
    public struct Result: Sendable {
        public let status: Int32
        public let stdout: Data
        public let stderr: String
    }

    public static func run(_ executable: URL, _ arguments: [String], timeout: Duration,
                           environment: [String: String]? = nil) async throws -> Result {
        let tmp = FileManager.default.temporaryDirectory.appending(path: "bandalf-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let outURL = tmp.appending(path: "stdout"), errURL = tmp.appending(path: "stderr")
        FileManager.default.createFile(atPath: outURL.path, contents: nil)
        FileManager.default.createFile(atPath: errURL.path, contents: nil)
        let out = try FileHandle(forWritingTo: outURL), err = try FileHandle(forWritingTo: errURL)
        defer { try? out.close(); try? err.close() }

        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        process.standardOutput = out
        process.standardError = err
        process.standardInput = FileHandle.nullDevice
        if let environment { process.environment = environment }

        let status: Int32 = try await withThrowingTaskGroup(of: Int32?.self) { group in
            group.addTask {
                try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Int32?, Error>) in
                    process.terminationHandler = { cont.resume(returning: $0.terminationStatus) }
                    do { try process.run() } catch { cont.resume(throwing: error) }
                }
            }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return nil
            }
            defer { group.cancelAll() }
            guard let first = try await group.next() else { return -1 }
            if let status = first { return status }
            process.terminate()
            // A tool that ignores SIGTERM gets SIGKILL after a grace period, so the group (and the caller) can finish.
            let pid = process.processIdentifier
            DispatchQueue.global().asyncAfter(deadline: .now() + 3) { if process.isRunning { kill(pid, SIGKILL) } }
            throw ToolError.timedOut(tool: executable.lastPathComponent, seconds: Int(timeout.components.seconds))
        }
        let stderr = (try? String(contentsOf: errURL, encoding: .utf8)) ?? ""
        return Result(status: status, stdout: (try? Data(contentsOf: outURL)) ?? Data(), stderr: stderr)
    }
}
#endif
