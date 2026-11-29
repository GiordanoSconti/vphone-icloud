# VSock integration (optional)

vphone-cli today opens **host → guest** vsock connections (`VPhoneControl` port 1337, camera 1338). Guest-initiated mint needs the opposite: host registers a listener on `VZVirtioSocketDevice`.

## Sketch (inside vphone-cli)

```swift
// Port reserved for Anisette mint (guest → host)
static let anisetteMintPort: UInt32 = 6973

func startAnisetteMintListener(device: VZVirtioSocketDevice) {
    let listener = VZVirtioSocketListener()
    // On accept: read length-prefixed JSON {"op":"mint","fresh":true},
    // HTTP GET http://127.0.0.1:6971/v1/get_headers?fresh=1, write JSON back.
    device.setSocketListener(listener, forPort: Self.anisetteMintPort)
}
```

Wire from `VPhoneAppDelegate` where the control channel already grabs `socketDevices.first`.

Until that lands, use `bridge.py` on TCP `:6972` (guest → vmnet gateway).

## Framing (shared with future vsock)

Request:

```json
{"op":"mint","fresh":true}
```

Response: raw Middleware `MintResponse` JSON (same fields as `GET /v1/get_headers`).
