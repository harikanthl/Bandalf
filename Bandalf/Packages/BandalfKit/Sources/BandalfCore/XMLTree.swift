// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

/// A small DOM over Foundation's `XMLParser`, for the UPnP descriptions, SOAP answers and host lists routers send.
/// Names are local (namespace prefixes dropped); text is entity-decoded by the parser.
public final class XMLTree: NSObject, XMLParserDelegate, @unchecked Sendable {
    public final class Node: @unchecked Sendable {
        public let name: String
        public internal(set) var text = ""
        public internal(set) var children: [Node] = []
        init(_ name: String) { self.name = name }

        /// Every descendant (depth-first) named `name`.
        public func all(_ name: String) -> [Node] {
            children.flatMap { ($0.name == name ? [$0] : []) + $0.all(name) }
        }
        public func first(_ name: String) -> Node? {
            for c in children { if c.name == name { return c }; if let d = c.first(name) { return d } }
            return nil
        }
        /// Trimmed text of the first descendant named `name`, nil if missing or empty.
        public func value(_ name: String) -> String? {
            let t = first(name)?.text.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return t.isEmpty ? nil : t
        }
    }

    private var stack: [Node] = []
    private var root = Node("#document")

    /// nil when the data isn't well-formed XML.
    public static func parse(_ data: Data) -> Node? {
        let tree = XMLTree()
        tree.stack = [tree.root]
        let parser = XMLParser(data: data)
        parser.delegate = tree
        parser.shouldProcessNamespaces = true
        parser.shouldResolveExternalEntities = false
        return parser.parse() ? tree.root : nil
    }

    public func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?,
                       qualifiedName: String?, attributes: [String: String] = [:]) {
        let node = Node(elementName.split(separator: ":").last.map(String.init) ?? elementName)
        stack.last?.children.append(node)
        stack.append(node)
    }

    public func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName: String?) {
        _ = stack.popLast()
    }

    public func parser(_ parser: XMLParser, foundCharacters string: String) { stack.last?.text += string }
}
