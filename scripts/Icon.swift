import AppKit

let folder = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
for size in [16, 32, 128, 256, 512] {
  for scale in [1, 2] {
    let pixels = size * scale
    let bitmap = NSBitmapImageRep(
      bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
      bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
      colorSpaceName: .deviceRGB,
      bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
    let transform = NSAffineTransform()
    transform.scale(by: CGFloat(pixels) / 1024)
    transform.concat()
    let shape = NSBezierPath(
      roundedRect: NSRect(x: 54, y: 54, width: 916, height: 916),
      xRadius: 212, yRadius: 212)
    NSGradient(
      starting: NSColor(calibratedRed: 0.31, green: 0.28, blue: 0.83, alpha: 1),
      ending: NSColor(calibratedRed: 0.16, green: 0.65, blue: 0.84, alpha: 1))!.draw(
        in: shape, angle: 65)
    let wave = NSBezierPath()
    wave.move(to: NSPoint(x: 182, y: 485))
    for (x, y) in [(332, 485), (430, 690), (549, 318), (656, 553), (734, 485), (842, 485)] {
      wave.line(to: NSPoint(x: x, y: y))
    }
    NSColor.white.setStroke()
    wave.lineWidth = 57
    wave.lineJoinStyle = .round
    wave.lineCapStyle = .round
    wave.stroke()
    NSGraphicsContext.restoreGraphicsState()
    let suffix = scale == 1 ? "" : "@2x"
    try bitmap.representation(using: .png, properties: [:])!.write(
      to: folder.appendingPathComponent("icon_\(size)x\(size)\(suffix).png"))
  }
}
