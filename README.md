# Whawazit

Native iOS/macOS Sign in with Apple and an Outpost-compatible identity API.

Sign in with Apple authenticates the user; iCloud is not a direct sign-in API.
The Swift client requests a nonce, sends the Apple identity token to Outpost, and
Outpost verifies it against Apple's public keys before storing the account. 
