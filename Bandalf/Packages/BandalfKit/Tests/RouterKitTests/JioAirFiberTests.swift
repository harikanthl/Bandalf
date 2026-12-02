// SPDX-License-Identifier: GPL-3.0-or-later
import BandalfCore
import Foundation
import Testing
@testable import RouterKit

/// Fixtures use the router's real field names with made-up values.
@Suite struct JioAirFiberTests {
    let wirelessJSON = """
    {"message":"Wireless Clients are retrieved successfully.","jsonrpc":"2.0","code":"OK_WIRELESS_CLIENTS","id":"1","status":"OK",
     "results":[
      {"droppedTx":"0","radio":"5 GHz","errorsRx":0,"bytesRx":4000,"droppedRx":"0","apName":"PRIMARY_5G","errorsTx":3,
       "timeConnected":"0 days, 1 hours, 2 minutes, 3 seconds ","macAddress":"DA:00:00:00:00:01","pktsTx":70,"ssid":"home",
       "pktsRx":57,"bytesTx":"9000","security":"wpa2-psk"}
     ]}
    """

    let lanJSON = """
    {"status":"OK","code":"OK_LAN_CLIENTS","results":[
      {"ipv6Address":"2409:40f0::1","macAddress":"da:00:00:00:00:01","recordId":1,"ipv4Address":"192.168.31.69","hostName":"Mac"},
      {"ipv6Address":"","macAddress":"00:00:5e:00:53:02","recordId":2,"ipv4Address":"192.168.31.29","hostName":"SetTopBox-0750"}
    ]}
    """

    let statsJSON = """
    {"status":"OK","code":"OK_DEVICE_STATISTICS_GET","results":[
      {"port":"LAN","rxBs":"111","txBs":"222","uptime":"0 days, 2 hours, 0 minutes, 0 seconds"},
      {"port":"WAN","rxBs":"5000000","txBs":700000,"uptime":"3 days, 0 hours, 0 minutes, 0 seconds"}
    ]}
    """

    func decode<T: Decodable>(_ json: String, as: T.Type) throws -> T {
        try #require(try JSONDecoder().decode(RPCEnvelope<T>.self, from: Data(json.utf8)).results)
    }

    @Test func mergesWifiWiredAndWan() throws {
        let now = Date(timeIntervalSince1970: 0)
        let snap = JioAirFiberAdapter.merge(
            wireless: try decode(wirelessJSON, as: [JioWirelessClient].self),
            lan: try decode(lanJSON, as: [JioLanClient].self),
            ports: try decode(statsJSON, as: [JioPortStatistics].self),
            at: now
        )
        #expect(snap.clients.count == 2)

        let mac = try #require(snap.clients.first { $0.id.mac == "da:00:00:00:00:01" })
        #expect(mac.hostname == "Mac")
        #expect(mac.ipv4 == "192.168.31.69")
        #expect(mac.ipv6 == ["2409:40f0::1"])
        #expect(mac.medium == .wifi(band: "5 GHz"))
        // AP transmit (bytesTx, sent as a string) is the device's download.
        #expect(mac.reading?.counters == ByteCounters(download: 9000, upload: 4000))
        #expect(mac.reading?.sessionSeconds == 3723)

        let stb = try #require(snap.clients.first { $0.hostname == "SetTopBox-0750" })
        #expect(stb.medium == .wired)
        #expect(stb.reading == nil)

        #expect(snap.wan?.counters == ByteCounters(download: 5_000_000, upload: 700_000))
        #expect(snap.wan?.sessionSeconds == 259_200)
        #expect(snap.lan?.counters == ByteCounters(download: 222, upload: 111))
    }

    @Test func parsesDurations() {
        #expect(JioParse.seconds(fromDuration: "0 days, 0 hours, 19 minutes, 58 seconds ") == 1198)
        #expect(JioParse.seconds(fromDuration: "") == nil)
        #expect(JioParse.seconds(fromDuration: "garbage") == nil)
    }

    @Test func errorEnvelopeDecodesWithoutResults() throws {
        let json = #"{"status":"ERROR","code":"ERR_SESSION_EXPIRED","message":"x"}"#
        let env = try JSONDecoder().decode(RPCEnvelope<[JioLanClient]>.self, from: Data(json.utf8))
        #expect(env.status == "ERROR")
        #expect(env.results == nil)
    }
}
