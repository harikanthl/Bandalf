// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Testing
@testable import SecurityKit

@Suite struct NucleiTests {
    // Shape of real nuclei v3 JSONL lines (values made up).
    let jsonl = """
    {"template-id":"hikvision-default-login","info":{"name":"Hikvision - Default Login","severity":"high","description":"Hikvision camera uses default credentials.","remediation":"Change the default password.","reference":["https://example.org/a"],"classification":{"cve-id":null}},"host":"192.168.31.40","matched-at":"http://192.168.31.40/login","ip":"192.168.31.40","matcher-name":"admin:12345","type":"http"}
    {"template-id":"CVE-2021-36260","info":{"name":"Hikvision Command Injection","severity":"critical","reference":"https://example.org/b","classification":{"cve-id":["cve-2021-36260"]}},"host":"192.168.31.40","matched-at":"http://192.168.31.40/SDK/webLanguage","type":"http"}
    not json at all
    {"template-id":"CVE-2021-36260","info":{"name":"dup","severity":"critical"},"host":"192.168.31.40","matched-at":"http://192.168.31.40/SDK/webLanguage"}
    """

    @Test func parsesFindingsAndSkipsJunkAndDuplicates() {
        let f = NucleiScan.parse(jsonl: Data(jsonl.utf8))
        #expect(f.count == 2)
        #expect(f[0].severity == .high)
        #expect(f[0].fix == "Change the default password.")
        #expect(f[0].evidence.contains("admin:12345"))
        #expect(f[1].cves == ["CVE-2021-36260"])
        #expect(f[1].references == ["https://example.org/b"])
        #expect(f[1].detail.contains("CVE-2021-36260"))
    }

    @Test func argumentsExcludeDangerousTemplates() {
        var o = NucleiOptions()
        o.includeDefaultLogins = false
        let args = NucleiScan.arguments(targetsFile: "/t", outputFile: "/o", options: o)
        let etags = args[args.firstIndex(of: "-etags")! + 1]
        for tag in ["intrusive", "dos", "fuzz", "default-login"] { #expect(etags.contains(tag)) }
        #expect(args[args.firstIndex(of: "-severity")! + 1] == "low,medium,high,critical")
    }

    @Test func kevMarksExploitedAndPromotesPriority() throws {
        let feed = #"{"vulnerabilities":[{"cveID":"CVE-2021-36260","requiredAction":"Apply updates per vendor instructions.","knownRansomwareCampaignUse":"Known"}]}"#
        let kev = try KEVCatalog(data: Data(feed.utf8))
        var f = Finding(source: .nuclei, rule: "x", severity: .medium, title: "t", detail: "d", target: "h", cves: ["CVE-2021-36260"])
        f = kev.annotate([f])[0]
        #expect(f.exploitedInTheWild)
        #expect(f.priority == .critical)
        #expect(f.fix == "Apply updates per vendor instructions.")
        #expect(f.evidence.contains("Used in ransomware campaigns (CISA)"))
    }
}

@Suite struct OsqueryTests {
    func check(_ id: String) -> OsqueryAudit.Check { OsqueryAudit.checks.first { $0.id == id }! }

    @Test func filevaultOffIsHigh() {
        #expect(check("filevault").evaluate([["encrypted": "0"]]).first?.severity == .high)
        #expect(check("filevault").evaluate([["encrypted": "1"]]).isEmpty)
    }

    @Test func sharingFlagsOnlyEnabledServices() {
        let f = check("sharing").evaluate([["remote_login": "1", "screen_sharing": "0", "file_sharing": "1"]])
        #expect(Set(f.map(\.rule)) == ["sharing.remote_login", "sharing.file_sharing"])
    }

    @Test func unsignedPersistenceIsMediumAppleIsSkippedAndDuplicatesCollapse() {
        let f = check("persistence").evaluate([
            ["label": "com.evil.updater", "exec": "/tmp/x", "signed": "0", "authority": ""],
            ["label": "com.good.helper", "exec": "/Applications/G.app/h", "signed": "1", "authority": "Developer ID Application: Good"],
            ["label": "com.good.helper", "exec": "/Applications/G.app/h", "signed": "1", "authority": "Developer ID Application: Good"],
            ["label": "com.apple.XProtect.daemon.scan.startup", "exec": "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect", "signed": "0", "authority": "Software Signing"],
            ["label": "com.apple.usbmuxd", "exec": "/System/Library/PrivateFrameworks/x", "signed": "1", "authority": "Software Signing"],
        ])
        #expect(f.count == 2)
        #expect(f.first { $0.title.contains("evil") }?.severity == .medium)
        #expect(f.first { $0.title.contains("good") }?.severity == .info)
    }

    @Test func executableHandlesPathsWithSpaces() {
        let exists: (String) -> Bool = { $0 == "/Applications/Logi Tune.app/Contents/MacOS/LogiTune" }
        #expect(OsqueryAudit.executable(program: nil, arguments: "/Applications/Logi Tune.app/Contents/MacOS/LogiTune --tray", exists: exists)
                == "/Applications/Logi Tune.app/Contents/MacOS/LogiTune")
        #expect(OsqueryAudit.executable(program: "/usr/bin/x", arguments: "ignored", exists: { _ in false }) == "/usr/bin/x")
    }

    @Test func parsesOsqueryJSON() {
        let rows = OsqueryAudit.parseRows(Data(#"[{"encrypted":"1","n":2}]"#.utf8))
        #expect(rows == [["encrypted": "1", "n": "2"]])
    }
}

@Suite struct PortProbeTests {
    @Test func riskyPortsBecomeFindingsAndWebPortsBecomeTargets() {
        let r = [PortProbe.HostResult(host: "192.168.31.29", open: [23, 80, 8080])]
        let f = PortProbe.findings(for: r, labels: ["192.168.31.29": "SetTopBox-0750"])
        #expect(f.count == 1)
        #expect(f[0].severity == .high)
        #expect(f[0].title == "Telnet is open on SetTopBox-0750 (192.168.31.29)")
        #expect(PortProbe.nucleiTargets(for: r) == ["192.168.31.29", "192.168.31.29:23", "192.168.31.29:8080"])
    }
}
