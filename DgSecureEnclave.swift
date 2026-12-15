// dg-pki's Secure Enclave signer: an ML-DSA-87 key created inside the Secure Enclave (macOS 26+). The key never
// leaves it; the file holds only an opaque handle this Mac's Enclave can use, and every signature needs Touch ID or
// the login password.
//
//   dg-pki-se create <key file> <public key PEM out>
//   dg-pki-se public <key file> <public key PEM out>
//   dg-pki-se sign <key file> <input> <signature out>     (pure ML-DSA-87, empty context)
//
// DG_PKI_TEST_NO_PRESENCE=1 creates a key without the presence requirement: tests only, never for real keys.
import CryptoKit
import Foundation
import Security

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("dg-pki-se: \(message)\n".utf8))
    exit(1)
}

/// DER length bytes.
func derLength(_ n: Int) -> [UInt8] {
    if n < 0x80 { return [UInt8(n)] }
    var bytes: [UInt8] = []
    var v = n
    while v > 0 { bytes.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
    return [0x80 | UInt8(bytes.count)] + bytes
}

/// SubjectPublicKeyInfo PEM for an ML-DSA-87 public key (id-ml-dsa-87, 2.16.840.1.101.3.4.3.19; no parameters).
func publicKeyPem(_ key: MLDSA87.PublicKey) -> String {
    let algorithm: [UInt8] = [0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]
    let raw = [UInt8](key.rawRepresentation)
    let bitString: [UInt8] = [0x03] + derLength(raw.count + 1) + [0x00] + raw
    let body = algorithm + bitString
    let spki = Data([0x30] + derLength(body.count) + body)
    return "-----BEGIN PUBLIC KEY-----\n" + spki.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]) +
        "\n-----END PUBLIC KEY-----\n"
}

func load(_ path: String) -> SecureEnclave.MLDSA87.PrivateKey {
    guard let data = FileManager.default.contents(atPath: path) else { fail("can't read \(path)") }
    do { return try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: data) } catch { fail("not a key of this Mac's Secure Enclave: \(error)") }
}

func write(_ data: Data, _ path: String, mode: Int16 = 0o644) {
    guard FileManager.default.createFile(atPath: path, contents: data, attributes: [.posixPermissions: mode]) else { fail("can't write \(path)") }
}

let args = CommandLine.arguments
guard SecureEnclave.isAvailable else { fail("no Secure Enclave on this Mac") }
switch (args.count > 1 ? args[1] : "", args.count) {
case ("create", 4):
    if FileManager.default.fileExists(atPath: args[2]) { fail("\(args[2]) already exists") }
    let flags: SecAccessControlCreateFlags = ProcessInfo.processInfo.environment["DG_PKI_TEST_NO_PRESENCE"] == "1"
        ? [.privateKeyUsage] : [.privateKeyUsage, .userPresence]
    guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil) else {
        fail("can't create the access control")
    }
    do {
        let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: access)
        write(key.dataRepresentation, args[2], mode: 0o600)
        write(Data(publicKeyPem(key.publicKey).utf8), args[3])
    } catch { fail("can't create the key: \(error)") }
case ("public", 4):
    write(Data(publicKeyPem(load(args[2]).publicKey).utf8), args[3])
case ("sign", 5):
    let key = load(args[2])
    guard let input = FileManager.default.contents(atPath: args[3]) else { fail("can't read \(args[3])") }
    do { write(try key.signature(for: input), args[4]) } catch { fail("signing failed (cancelled?): \(error)") }
default:
    fail("usage: create <key> <pub.pem> | public <key> <pub.pem> | sign <key> <in> <sig out>")
}
