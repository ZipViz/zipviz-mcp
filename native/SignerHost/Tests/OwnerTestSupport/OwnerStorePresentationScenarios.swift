import Foundation
import SignerHostMac

public enum OwnerStorePresentationFailure: Error { case assertion(String) }

/// Owner presentation policy only; it cannot initialize, create, authenticate or
/// authorize anything. The coordinator enforces every operation independently.
public enum OwnerStorePresentationScenarios {
    public static func run() throws -> Int {
        var checks = 0
        func expect(_ condition: Bool, _ message: String) throws {
            guard condition else { throw OwnerStorePresentationFailure.assertion(message) }; checks += 1
        }
        let fresh = OwnerStorePresentation(initialized: false, hasHeldCredentials: false)
        try expect(fresh == .initializeEmptyStore, "fresh owner setup showed an unavailable error")
        try expect(fresh.canInitialize && !fresh.canMutate, "fresh owner setup enabled unauthenticated identity operations")
        try expect(fresh.guidance.contains("Initialize store") && fresh.guidance.contains("review") && fresh.guidance.contains("No key"), "initialization guidance omitted separate consent or no-key outcome")
        let retained = OwnerStorePresentation(initialized: false, hasHeldCredentials: true)
        try expect(retained == .recoverMissingStore, "retained credentials were mistaken for a clean first run")
        try expect(!retained.canInitialize && !retained.canMutate, "missing state with retained credentials allowed reset")
        try expect(retained.guidance.contains("recovery") && !retained.guidance.contains("Choose Initialize"), "retained state encouraged initialization")
        for hasCredentials in [false, true] {
            let ready = OwnerStorePresentation(initialized: true, hasHeldCredentials: hasCredentials)
            try expect(ready == .ready && !ready.canInitialize && ready.canMutate, "valid store did not retain explicit existing owner operations")
        }
        for outcome in ["E_OWNER_DENIED", "E_SIGNER_UNAVAILABLE"] {
            try expect(OwnerStorePresentation.ready.display(operationStatus: outcome) == outcome, "refresh hid the native operation outcome")
            let freshMessage = fresh.display(operationStatus: outcome)
            try expect(freshMessage.contains(outcome) && freshMessage.contains("Initialize store"), "first-run guidance replaced an operation denial or unknown outcome")
            let recoveryMessage = retained.display(operationStatus: outcome)
            try expect(recoveryMessage.contains(outcome) && recoveryMessage.contains("recovery"), "missing-store guidance replaced the native operation outcome")
        }
        return checks
    }
}
