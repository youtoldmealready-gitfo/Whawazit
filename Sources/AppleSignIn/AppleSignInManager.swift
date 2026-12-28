import AuthenticationServices
import CryptoKit
import Foundation
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

public struct AppleSignInResult: Sendable {
    public let identityToken: String
    public let authorizationCode: String?
    public let nonce: String
    public let email: String?
    public let subject: String?

    public init(
        identityToken: String,
        authorizationCode: String?,
        nonce: String,
        email: String?,
        subject: String?
    ) {
        self.identityToken = identityToken
        self.authorizationCode = authorizationCode
        self.nonce = nonce
        self.email = email
        self.subject = subject
    }
}

public final class AppleSignInManager: NSObject, ASAuthorizationControllerDelegate,
    ASAuthorizationControllerPresentationContextProviding
{
    public enum SignInError: LocalizedError {
        case missingIdentityToken
        case unsupportedCredential

        public var errorDescription: String? {
            switch self {
            case .missingIdentityToken:
                return "Apple did not return an identity token."
            case .unsupportedCredential:
                return "Apple returned an unsupported credential."
            }
        }
    }

    private var rawNonce: String?
    private var completion: ((Result<AppleSignInResult, Error>) -> Void)?
    private var controller: ASAuthorizationController?

    public override init() {
        super.init()
    }

    public func signIn(
        completion: @escaping (Result<AppleSignInResult, Error>) -> Void
    ) {
        let nonce = Self.randomNonce()
        rawNonce = nonce
        self.completion = completion

        let request = ASAuthorizationAppleIDProvider().createRequest()
        request.requestedScopes = [.fullName, .email]
        request.nonce = Self.sha256(nonce)

        let authorizationController = ASAuthorizationController(
            authorizationRequests: [request]
        )
        authorizationController.delegate = self
        authorizationController.presentationContextProvider = self
        controller = authorizationController
        authorizationController.performRequests()
    }

    public func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        guard let credential = authorization.credential as? ASAuthorizationAppleIDCredential else {
            completion?(.failure(SignInError.unsupportedCredential))
            finish()
            return
        }
        guard let nonce = rawNonce,
              let identityData = credential.identityToken,
              let identityToken = String(data: identityData, encoding: .utf8)
        else {
            completion?(.failure(SignInError.missingIdentityToken))
            finish()
            return
        }

        let authorizationCode = credential.authorizationCode
            .flatMap { String(data: $0, encoding: .utf8) }

        let result = AppleSignInResult(
            identityToken: identityToken,
            authorizationCode: authorizationCode,
            nonce: nonce,
            email: credential.email,
            subject: credential.user
        )
        completion?(.success(result))
        finish()
    }

    public func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        completion?(.failure(error))
        finish()
    }

    public func presentationAnchor(
        for controller: ASAuthorizationController
    ) -> ASPresentationAnchor {
#if os(iOS)
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first { $0.isKeyWindow } ?? UIWindow()
#elseif os(macOS)
        NSApplication.shared.windows.first { $0.isKeyWindow }
            ?? NSWindow(contentRect: .zero, styleMask: [], backing: .buffered, defer: false)
#endif
    }

    private func finish() {
        completion = nil
        rawNonce = nil
        controller = nil
    }

    static func randomNonce(length: Int = 32) -> String {
        let charset = Array("0123456789ABCDEFGHIJKLMNOPQRSTUVXYZabcdefghijklmnopqrstuvwxyz-._")
        var bytes = [UInt8](repeating: 0, count: length)
        var generator = SystemRandomNumberGenerator()
        for index in bytes.indices {
            bytes[index] = UInt8.random(in: 0...255, using: &generator)
        }
        return String(bytes.map { charset[Int($0) % charset.count] })
    }

    static func sha256(_ input: String) -> String {
        let digest = SHA256.hash(data: Data(input.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
