// macOS local launcher only. Never accept credentials in arguments or print diagnostics with values.
import Foundation
import Security

let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "io.mixedbits.menterelay.simulator.v1",
    kSecAttrAccount as String: "approved-simulators",
    kSecAttrSynchronizable as String: false
]
guard CommandLine.arguments.count == 2 else { exit(2) }
switch CommandLine.arguments[1] {
case "read":
    guard isatty(STDOUT_FILENO) == 0 else { exit(2) }
    var result: CFTypeRef?
    var request = query
    request[kSecReturnData as String] = true
    let status = SecItemCopyMatching(request as CFDictionary, &result)
    if status == errSecItemNotFound { exit(3) }
    guard status == errSecSuccess, let data = result as? Data else { exit(1) }
    FileHandle.standardOutput.write(data)
case "write":
    let data = FileHandle.standardInput.readDataToEndOfFile()
    guard !data.isEmpty, data.count <= 4096 else { exit(2) }
    let values = [kSecValueData as String: data]
    let status = SecItemUpdate(query as CFDictionary, values as CFDictionary)
    if status == errSecItemNotFound {
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { exit(1) }
    } else if status != errSecSuccess { exit(1) }
case "forget":
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else { exit(1) }
default: exit(2)
}
