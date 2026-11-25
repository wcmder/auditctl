import Foundation
import Security

// Secrets enter through stdin, never process arguments or temporary files.
do {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    let request = try JSONSerialization.jsonObject(with: data) as! [String: String]
    guard let action = request["action"], let service = request["service"], let account = request["account"], !service.isEmpty, !account.isEmpty else { exit(1) }
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account
    ]
    var status: OSStatus = errSecParam
    switch action {
    case "set":
        guard let secret = request["secret"] else { exit(1) }
        let value = Data(secret.utf8)
        status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: value] as CFDictionary)
        if status == errSecItemNotFound {
            var entry = query
            entry[kSecValueData as String] = value
            status = SecItemAdd(entry as CFDictionary, nil)
        }
    case "get":
        var lookup = query
        lookup[kSecReturnData as String] = true
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        status = SecItemCopyMatching(lookup as CFDictionary, &result)
        if status == errSecSuccess, let secret = result as? Data {
            FileHandle.standardOutput.write(secret)
        }
    case "delete":
        status = SecItemDelete(query as CFDictionary)
        if status == errSecItemNotFound { status = errSecSuccess }
    default: break
    }
    if status != errSecSuccess {
        let message = SecCopyErrorMessageString(status, nil) as String? ?? "Keychain operation failed"
        FileHandle.standardError.write(Data(message.utf8))
        exit(1)
    }
} catch {
    FileHandle.standardError.write(Data("Invalid Keychain request".utf8))
    exit(1)
}
