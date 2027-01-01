// Makes the encrypted-dns-*.plist files that network_dns's tests read: DNS settings as the Network Extension framework
// archives them, over HTTPS, over TLS and plain, and a DNS proxy's configuration. Nothing is installed or changed.
//
// Usage: swiftc encrypted-dns.swift -o /tmp/encrypted-dns && /tmp/encrypted-dns crates/mac-sys/testdata
import Foundation
import NetworkExtension

func write(_ object: NSObject, _ name: String) throws {
    let data = try NSKeyedArchiver.archivedData(withRootObject: ["DNS": object], requiringSecureCoding: true)
    try data.write(to: URL(fileURLWithPath: CommandLine.arguments[1] + "/encrypted-dns-" + name + ".plist"))
}

let https = NEDNSOverHTTPSSettings(servers: ["192.0.2.1"])
https.serverURL = URL(string: "https://dns.example/dns-query")
try write(https, "https")
let tls = NEDNSOverTLSSettings(servers: ["192.0.2.1"])
tls.serverName = "dns.example"
try write(tls, "tls")
try write(NEDNSSettings(servers: ["192.0.2.1"]), "plain")
let proxy = NEDNSProxyProviderProtocol()
proxy.providerBundleIdentifier = "com.example.dns-proxy"
try write(proxy, "proxy")
