// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import RouterFakes
import Testing

@Suite struct FakeServerSmokeTests {
    @Test func servesAndRecords() async throws {
        let server = try await FakeHTTPServer { req in .json(["path": req.path, "got": req.bodyText]) }
        defer { server.stop() }
        var r = URLRequest(url: URL(string: "\(server.baseURL)/hello?x=1")!)
        r.httpMethod = "POST"
        r.httpBody = Data("ping".utf8)
        let (data, response) = try await URLSession.shared.data(for: r)
        #expect((response as? HTTPURLResponse)?.statusCode == 200)
        #expect((try JSONSerialization.jsonObject(with: data) as? [String: String]) == ["path": "/hello", "got": "ping"])
        #expect(server.requests.map(\.query) == ["x=1"])
    }
}
