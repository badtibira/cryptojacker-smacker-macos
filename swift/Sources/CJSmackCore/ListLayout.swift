import Foundation

/// How tall the app's two lists may be, so that they, their headings and the
/// Activity log share the window instead of pushing it past the screen edge.
public enum ListLayout {
    public static let minList: Double = 90

    public struct Fit: Equatable, Sendable {
        public var findings: Double
        public var hooks: Double
        /// Tallest each list can be dragged without shrinking the other.
        public var findingsMax: Double
        public var hooksMax: Double
        /// Height the whole area needs. More than `available` only in a very
        /// small window, where the area scrolls.
        public var contentHeight: Double
    }

    /// `wantFindings` / `wantHooks`: the heights the user dragged to, or nil when
    /// that list isn't showing. `fixed`: everything else in the area (headings,
    /// grip bars, the smallest useful Activity log).
    public static func fit(available: Double, fixed: Double,
                           wantFindings: Double?, wantHooks: Double?) -> Fit {
        let room = max(0, available - fixed)
        var f = wantFindings.map { max($0, minList) } ?? 0
        var h = wantHooks.map { max($0, minList) } ?? 0
        if f + h > room {
            // Give each its minimum, then share what is left in proportion.
            let minF = wantFindings == nil ? 0 : minList
            let minH = wantHooks == nil ? 0 : minList
            let spare = max(0, room - minF - minH)
            let extra = (f - minF) + (h - minH)
            let k = extra > 0 ? min(1, spare / extra) : 0
            f = minF + (f - minF) * k
            h = minH + (h - minH) * k
        }
        return Fit(findings: f, hooks: h,
                   findingsMax: max(minList, room - h), hooksMax: max(minList, room - f),
                   contentHeight: max(available, fixed + f + h))
    }
}
