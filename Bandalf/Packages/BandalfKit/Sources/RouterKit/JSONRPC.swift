// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// Decodes a number the router may send either as a JSON number or as a string ("0").
struct LenientUInt64: Decodable, Sendable, Hashable {
    let value: UInt64
    init(_ value: UInt64) { self.value = value }
    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let n = try? c.decode(UInt64.self) {
            value = n
        } else if let d = try? c.decode(Double.self), d >= 0 {
            value = UInt64(d)
        } else if let s = try? c.decode(String.self), let n = UInt64(s.trimmingCharacters(in: .whitespaces)) {
            value = n
        } else {
            value = 0
        }
    }
}

/// The envelope Jio's `/WCGI` endpoint wraps every answer in.
struct RPCEnvelope<Results: Decodable>: Decodable {
    let status: String?
    let code: String?
    let message: String?
    let results: Results?
}

struct RPCRequest<Params: Encodable>: Encodable {
    let jsonrpc = "2.0"
    let method: String
    let params: Params
    let id: String
}

struct EmptyParams: Codable, Sendable {}
