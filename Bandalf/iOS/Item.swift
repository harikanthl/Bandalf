//
//  Item.swift
//  Bandalf
//
//  Created by harikanth lingutla on 01/12/26.
//

import Foundation
import SwiftData

@Model
final class Item {
    var timestamp: Date
    
    init(timestamp: Date) {
        self.timestamp = timestamp
    }
}
