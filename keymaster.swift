// Keymaster, access Keychain secrets guarded by TouchID
//
import Foundation
import LocalAuthentication

let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics

func getPassword(key: String) -> String? {
  let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrLabel as String: key,
    kSecMatchLimit as String: kSecMatchLimitOne,
    kSecReturnData as String: true
  ]
  var item: CFTypeRef?
  let status = SecItemCopyMatching(query as CFDictionary, &item)

  guard status == errSecSuccess,
    let passwordData = item as? Data,
    let password = String(data: passwordData, encoding: String.Encoding.utf8)
  else { return nil }

  return password
}

func usage() {
  print("keymaster-get key")
}

func main() {
  let inputArgs: [String] = Array(CommandLine.arguments.dropFirst())
  if (inputArgs.count != 1) {
    usage()
    exit(EXIT_FAILURE)
  }
  let key = inputArgs[0]

  let context = LAContext()
  context.touchIDAuthenticationAllowableReuseDuration = 0

  var error: NSError?
  guard context.canEvaluatePolicy(policy, error: &error) else {
    print("This Mac doesn't support deviceOwnerAuthenticationWithBiometrics")
    exit(EXIT_FAILURE)
  }

  context.evaluatePolicy(policy, localizedReason: "access to your password") { success, error in
    if success && error == nil {
      guard let password = getPassword(key: key) else {
        print("Error getting password")
        exit(EXIT_FAILURE)
      }
      print(password)
      exit(EXIT_SUCCESS)
    } else {
      let errorDescription = error?.localizedDescription ?? "Unknown error"
      print("Error \(errorDescription)")
      exit(EXIT_FAILURE)
    }
  }
  dispatchMain()
}

main()
