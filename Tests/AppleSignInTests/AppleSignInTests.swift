import XCTest
@testable import AppleSignIn

final class AppleSignInTests: XCTestCase {
    func testNonceIsGeneratedWithRequestedLength() {
        let nonce = AppleSignInManager.randomNonce(length: 32)
        XCTAssertEqual(nonce.count, 32)
    }

    func testSha256ProducesExpectedDigest() {
        XCTAssertEqual(
            AppleSignInManager.sha256("abc"),
            "ba7816bf8f01cfea414140de5dae2223"
                + "b00361a396177a9cb410ff61f20015ad"
        )
    }
}
