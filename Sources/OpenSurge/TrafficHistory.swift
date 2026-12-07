import Foundation

struct TrafficBucket: Codable {
  var date: Date
  var upload: Int64
  var download: Int64
}
struct TrafficHistory {
  private(set) var buckets: [TrafficBucket]
  private let file: URL
  private var dirty = false
  private var lastWrite = Date.distantPast
  init(folder: URL) {
    file = folder.appendingPathComponent("traffic-history.json")
    buckets = (try? JSONDecoder().decode([TrafficBucket].self, from: Data(contentsOf: file))) ?? []
  }
  mutating func record(up: Int64, down: Int64, at date: Date) {
    guard up > 0 || down > 0, let hour = Calendar.current.dateInterval(of: .hour, for: date)?.start
    else { return }
    if let index = buckets.lastIndex(where: { $0.date == hour }) {
      buckets[index].upload += up
      buckets[index].download += down
    } else {
      buckets.append(TrafficBucket(date: hour, upload: up, download: down))
    }
    buckets.removeAll { $0.date.timeIntervalSince(date) < -35 * 86400 }
    dirty = true
    if date.timeIntervalSince(lastWrite) > 10 { flush() }
  }
  mutating func flush() {
    guard dirty else { return }
    do {
      try JSONEncoder().encode(buckets).write(to: file, options: .atomic)
      lastWrite = Date()
      dirty = false
    } catch { /* Retry on the next sample or shutdown. */  }
  }
  func totals(_ component: Calendar.Component) -> (Int64, Int64) {
    guard let period = Calendar.current.dateInterval(of: component, for: Date()) else {
      return (0, 0)
    }
    return buckets.filter { period.contains($0.date) }.reduce((0, 0)) {
      ($0.0 + $1.upload, $0.1 + $1.download)
    }
  }
  var today: [Int64] {
    var sums = Array(repeating: Int64(0), count: 24)
    for item in buckets where Calendar.current.isDateInToday(item.date) {
      sums[Calendar.current.component(.hour, from: item.date)] += item.upload + item.download
    }
    return sums
  }
}
