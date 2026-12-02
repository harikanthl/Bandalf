// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import SecurityKit

@Suite struct UPnPTests {
    @Test func readsLocationFromSSDP() {
        let r = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLocation: http://192.168.31.1:5000/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
        #expect(UPnPAudit.location(fromSSDP: r)?.absoluteString == "http://192.168.31.1:5000/rootDesc.xml")
    }

    @Test func findsWANIPConnectionControlURL() throws {
        let xml = """
        <?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>JioRouter</friendlyName>
        <deviceList><device><serviceList>
          <service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><controlURL>/ctl/CmnIfCfg</controlURL></service>
          <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>
        </serviceList></device></deviceList></device></root>
        """
        let gw = try #require(UPnPAudit.gateway(fromDescription: Data(xml.utf8), location: URL(string: "http://192.168.31.1:5000/rootDesc.xml")!))
        #expect(gw.controlURL.absoluteString == "http://192.168.31.1:5000/ctl/IPConn")
        #expect(gw.serviceType == "urn:schemas-upnp-org:service:WANIPConnection:1")
        #expect(gw.friendlyName == "JioRouter")
    }

    @Test func parsesMappingSOAPResponse() throws {
        let xml = """
        <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
        <NewRemoteHost></NewRemoteHost><NewExternalPort>8080</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>80</NewInternalPort>
        <NewInternalClient>192.168.31.40</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>IPCam</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>
        </u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>
        """
        let m = try #require(UPnPAudit.mapping(from: UPnPAudit.soapValues(Data(xml.utf8))))
        #expect(m == PortMapping(externalPort: 8080, proto: "TCP", internalClient: "192.168.31.40", internalPort: 80, description: "IPCam", enabled: true, leaseSeconds: 0))
    }

    @Test func carrierNATLowersSeverity() {
        let gw = UPnPGateway(location: URL(string: "http://192.168.31.1:5000/d.xml")!, controlURL: URL(string: "http://192.168.31.1:5000/c")!, serviceType: "x", friendlyName: nil)
        let m = PortMapping(externalPort: 8080, proto: "TCP", internalClient: "192.168.31.40", internalPort: 80, description: "", enabled: true, leaseSeconds: 0)
        let behindCGNAT = UPnPAudit.findings(gateway: gw, mappings: [m], externalIP: "100.72.10.5", labels: ["192.168.31.40": "Camera"])
        let publicIP = UPnPAudit.findings(gateway: gw, mappings: [m], externalIP: "49.36.10.5")
        #expect(behindCGNAT.count == 2 && behindCGNAT[1].severity == .low)
        #expect(behindCGNAT[1].title == "Camera (192.168.31.40) opened port 8080/TCP to the internet")
        #expect(publicIP[1].severity == .medium)
        #expect(UPnPAudit.isBehindCarrierNAT("100.64.0.1") && !UPnPAudit.isBehindCarrierNAT("49.36.10.5"))
    }

    @Test func ipv6GlobalAddressesFlagged() {
        let f = UPnPAudit.ipv6Findings(devices: [("Mac", ["fe80::1", "2409:40f0:101:1305::69"]), ("TV", ["fe80::2"])])
        #expect(f.count == 1)
        #expect(f[0].evidence == ["Mac: 2409:40f0:101:1305::69"])
        #expect(UPnPAudit.ipv6Findings(devices: [("TV", ["fe80::2"])]).isEmpty)
    }
}
