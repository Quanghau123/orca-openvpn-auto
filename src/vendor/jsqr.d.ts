export interface QrPoint {
  x: number
  y: number
}

export interface QrCodeResult {
  data: string
  version: number
  location: {
    topRightCorner: QrPoint
    topLeftCorner: QrPoint
    bottomRightCorner: QrPoint
    bottomLeftCorner: QrPoint
  }
}

export interface JsQrOptions {
  inversionAttempts?: 'dontInvert' | 'onlyInvert' | 'attemptBoth' | 'invertFirst'
}

declare function jsQR(
  data: Uint8ClampedArray,
  width: number,
  height: number,
  options?: JsQrOptions
): QrCodeResult | null

export default jsQR
