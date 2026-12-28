import XCTest
import SignerHostOwnerTestSupport

final class OwnerInterfaceTests: XCTestCase {
    @MainActor func testRegistrationPresentationLifecycle() async throws { try await OwnerScenarios.registrationPresentationLifecycle() }
    @MainActor func testRegistryCredentialIsolation() async throws { try await OwnerScenarios.registryCredentialIsolation() }
    @MainActor func testRegistrationReviewPhaseIsolation() async throws { try await OwnerScenarios.reviewPhaseIsolation() }
    @MainActor func testEOFWhileReviewsAreBlocked() async throws { try await OwnerScenarios.stdioEOF() }
    @MainActor func testCommittingMessageRecoverySelection() async throws { try await OwnerScenarios.messageRecoverySelection() }
    @MainActor func testCommandLineIsClosedAndHelpNeedsNoRuntime() async throws { try await OwnerScenarios.commandLine() }
    @MainActor func testReviewShowsEntireMessageAndStableBindingWithVisibleControls() async throws { try await OwnerScenarios.fullReview() }
    @MainActor func testRegistryPolicyAcceptsOnlyFixedClosedProductionRoutes() async throws { try await OwnerScenarios.fixedRoutes() }
    @MainActor func testLiveIdentityLookupRejectsWrongNameKeyStatusAndDuplicateMembers() async throws { try await OwnerScenarios.identityValidation() }
    @MainActor func testExistingAgentExistingKeyLinkKeepsProofNativeAndOneUse() async throws { try await OwnerScenarios.existingKeyLink() }
    @MainActor func testRefusesForgedChallengeBeforeAnyPrivateOperation() async throws { try await OwnerScenarios.forgedChallenge() }
    @MainActor func testDeniedCapabilityNeverSignsAndUnknownSubmissionIsNeverRetried() async throws { try await OwnerScenarios.denialAndNoRetry() }
    @MainActor func testRegisterExistingAgentUsesSameCredentialAndNativeApprovalThenLiveBinding() async throws { try await OwnerScenarios.registration() }
    @MainActor func testRejectsApprovalOriginAndRecoversOnlyKnownSignupWithoutNewProof() async throws { try await OwnerScenarios.recoveryAndOrigin() }
    @MainActor func testReviewDenialDoesNotAuthenticate() async throws { try await OwnerScenarios.freshConsent() }
}
