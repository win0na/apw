# Apple roots

DER certificates published by Apple at
<https://www.apple.com/certificateauthority/>.

| File | Subject | SHA-256 |
| --- | --- | --- |
| `AppleRootCA.der` | `Apple Root CA` | `B0:B1:73:0E:CB:C7:FF:45:05:14:2C:49:F1:29:5E:6E:DA:6B:CA:ED:7E:2C:68:C5:BE:91:B5:A1:10:01:F0:24` |
| `AppleRootCA-G3.der` | `Apple Root CA - G3` | `63:34:3A:BF:B8:9A:6A:03:EB:B5:7E:9B:3F:5F:A7:BE:7C:4F:5C:75:6F:30:17:B3:A8:C4:88:C3:65:3E:91:79` |

`gsa.apple.com` and `setup.icloud.com` chain to `Apple Root CA`. Many
Mozilla-derived CA bundles no longer include it, so `apw` embeds both roots and
adds them as extra anchors beside the platform store; neither replaces the
system anchors. Extra anchors are unavailable on Android and wasm, where
reqwest rejects the combination. The files are public certificates, not
secrets.
