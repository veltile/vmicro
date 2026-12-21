import Testing
@testable import VZMicroKit

@Suite struct StandaloneStopAdmissionTests {
    @Test func retainsUnownedStandaloneAndRefusesAnyManagedBinding() {
        func record(
            generation: String? = nil, owner: String? = nil,
            attempt: String? = nil, claim: String? = nil
        ) -> InstanceRecord {
            InstanceRecord(
                pid: 7, socket_path: "/fixture/relay.sock", image: "/fixture/image",
                created_unix: 1, generation: generation, attempt_id: attempt,
                owner_run_id: owner, spawn_claim_id: claim
            )
        }
        let claim = String(repeating: "c", count: 32)
        #expect(record().permitsStandaloneStopByName)
        #expect(record(generation: "12ab", claim: claim).permitsStandaloneStopByName)
        #expect(record(generation: "12AB").permitsStandaloneStopByName)
        #expect(!record(owner: "x").permitsStandaloneStopByName)
        #expect(!record(owner: "").permitsStandaloneStopByName)
        #expect(!record(generation: "12ab", attempt: String(repeating: "a", count: 32),
                        claim: claim).permitsStandaloneStopByName)
        #expect(!record(attempt: "").permitsStandaloneStopByName)
        #expect(!record(claim: claim).permitsStandaloneStopByName)
        #expect(!record(generation: "non-hex", claim: claim).permitsStandaloneStopByName)
        #expect(!record(generation: "12ab", claim: "invalid").permitsStandaloneStopByName)
    }
}
