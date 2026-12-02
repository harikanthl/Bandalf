// SPDX-License-Identifier: GPL-3.0-or-later
import AppKit
import RouterKit
import SwiftUI

/// Settings › Router recipes: the routers Bandalf learned (or downloaded), and sharing them with everyone.
struct RecipesCard: View {
    @Environment(Monitor.self) private var monitor
    @State private var recipes: [RouterRecipe] = []
    @State private var catalog: [RecipeCatalog.Entry]?
    @State private var message: String?

    var body: some View {
        Card(title: "Router recipes") {
            Text("Recipes let Bandalf read routers it has no built-in support for. They're written by AI agents and tested against a real router; they only read, and never contain your password.")
                .font(.caption).foregroundStyle(Palette.inkMuted).fixedSize(horizontal: false, vertical: true)
            if recipes.isEmpty { Text("None saved on this Mac.").font(.callout).foregroundStyle(Palette.inkFaint) }
            ForEach(recipes) { r in
                HStack {
                    Image(systemName: "doc.text").foregroundStyle(Palette.aether)
                    Text(r.name).foregroundStyle(Palette.ink)
                    if monitor.config.kind == .recipe && monitor.config.recipeName == r.name {
                        Text("in use").font(.caption).foregroundStyle(Palette.elven)
                    }
                    Spacer()
                    Button("Share") { if let url = RecipeCatalog.shareURL(r) { NSWorkspace.shared.open(url) } }
                        .buttonStyle(ChipButtonStyle())
                        .help("Opens GitHub with this recipe filled in, to propose it for the community catalog")
                }
            }
            HStack {
                Button("Browse community recipes") {
                    Task {
                        do { catalog = try await RecipeCatalog.index(); message = catalog?.isEmpty == true ? "The catalog is empty so far." : nil }
                        catch { message = "Couldn't load the catalog: \(error.localizedDescription)" }
                    }
                }
                .buttonStyle(ChipButtonStyle())
                Spacer()
            }
            if let catalog, !catalog.isEmpty {
                ForEach(catalog, id: \.name) { e in
                    HStack {
                        Text(e.name).font(.callout).foregroundStyle(Palette.ink)
                        Spacer()
                        Button(recipes.contains { $0.name == e.name } ? "Installed" : "Install") {
                            Task {
                                do { _ = try await RecipeCatalog.install(e); recipes = RecipeStore.all() }
                                catch { message = "\(e.name): \(error)" }
                            }
                        }
                        .buttonStyle(ChipButtonStyle())
                        .disabled(recipes.contains { $0.name == e.name })
                    }
                }
            }
            if let message { Text(message).font(.caption).foregroundStyle(Palette.inkMuted) }
        }
        .onAppear { recipes = RecipeStore.all() }
    }
}
