import Foundation
import CoreWLAN

func bandStr(_ b: CWChannelBand) -> String {
    switch b {
    case .band2GHz: return "2.4GHz"
    case .band5GHz: return "5GHz"
    case .band6GHz: return "6GHz"
    default: return "Unknown"
    }
}

func widthMhz(_ w: CWChannelWidth) -> Int {
    switch w {
    case .width20MHz: return 20
    case .width40MHz: return 40
    case .width80MHz: return 80
    case .width160MHz: return 160
    default: return 20
    }
}

func phyStr(_ p: CWPHYMode) -> String {
    switch p {
    case .mode11a: return "802.11a"
    case .mode11b: return "802.11b"
    case .mode11g: return "802.11g"
    case .mode11n: return "802.11n"
    case .mode11ac: return "802.11ac"
    case .mode11ax: return "802.11ax"
    default: return "Unknown"
    }
}

let args = CommandLine.arguments
let doScan = args.contains("--scan")

let client = CWWiFiClient.shared()
guard let iface = client.interface() else {
    let err: [String: Any] = ["error": "No Wi-Fi interface found"]
    if let data = try? JSONSerialization.data(withJSONObject: err),
       let str = String(data: data, encoding: .utf8) {
        print(str)
    }
    exit(1)
}

var current: [String: Any] = [
    "interface": iface.interfaceName ?? "en0",
    "powerOn": iface.powerOn(),
    "ssid": iface.ssid() ?? "",
    "bssid": iface.bssid() ?? "",
    "countryCode": iface.countryCode() ?? "",
    "phy": phyStr(iface.activePHYMode()),
    "rssi": iface.rssiValue(),
    "noise": iface.noiseMeasurement(),
    "snr": iface.rssiValue() - iface.noiseMeasurement(),
    "txRate": iface.transmitRate(),
    "txPower": iface.transmitPower(),
    "timestamp": Date().timeIntervalSince1970
]

if let ch = iface.wlanChannel() {
    current["channel"] = ch.channelNumber
    current["band"] = bandStr(ch.channelBand)
    current["width"] = widthMhz(ch.channelWidth)
} else {
    current["channel"] = 0
    current["band"] = "Unknown"
    current["width"] = 0
}

var payload: [String: Any] = ["current": current]

if doScan {
    var list: [[String: Any]] = []
    do {
        let nets = try iface.scanForNetworks(withName: nil)
        let sorted = nets.sorted { $0.rssiValue > $1.rssiValue }
        for n in sorted {
            let ch = n.wlanChannel
            list.append([
                "ssid": n.ssid ?? "<hidden>",
                "bssid": n.bssid ?? "",
                "channel": ch?.channelNumber ?? 0,
                "band": ch != nil ? bandStr(ch!.channelBand) : "Unknown",
                "width": ch != nil ? widthMhz(ch!.channelWidth) : 20,
                "rssi": n.rssiValue,
                "noise": n.noiseMeasurement,
                "beaconInterval": n.beaconInterval,
                "countryCode": n.countryCode ?? ""
            ])
        }
    } catch {
        payload["scanError"] = "\(error)"
    }
    payload["networks"] = list
}

if let data = try? JSONSerialization.data(withJSONObject: payload, options: []),
   let str = String(data: data, encoding: .utf8) {
    print(str)
}
