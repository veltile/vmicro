import Foundation
import Testing
@testable import VZMicroKit

@Suite struct RequestedStopProofTests {
    @Test func stopObserverMayBeatSuccessfulCallbackWithoutPrematureProof() {
        var proof = RequestedVZStopProof()
        #expect(proof.begin(observation: .runningOrPaused, now: 10) == .callStop)
        #expect(proof.observe(matchesOwner: true, observation: .stopped, now: 11) == .wait)
        #expect(proof.begin(observation: .stopped, now: 12) == .wait)
        #expect(proof.callback(matchesOwner: true, succeeded: true, observation: .stopped, now: 13) == .observedStopped)
        #expect(proof.observe(matchesOwner: true, observation: .stopped, now: 14) == .wait)
    }

    @Test func successfulCallbackWithoutCurrentStoppedDoesNotPublish() {
        var proof = RequestedVZStopProof()
        #expect(proof.begin(observation: .runningOrPaused, now: 1) == .callStop)
        #expect(proof.callback(matchesOwner: true, succeeded: true, observation: .stopping, now: 2) == .wait)
        #expect(proof.observe(matchesOwner: false, observation: .stopped, now: 3) == .wait)
        #expect(proof.observe(matchesOwner: true, observation: .stopped, now: 4) == .observedStopped)
    }

    @Test func anErrorOrUnavailableStateNeverBecomesARequestedReceipt() {
        var proof = RequestedVZStopProof()
        #expect(proof.begin(observation: .runningOrPaused, now: 1) == .callStop)
        #expect(proof.observe(matchesOwner: true, observation: .stopped, now: 2) == .wait)
        #expect(proof.callback(matchesOwner: true, succeeded: false, observation: .stopped, now: 3) == .preserve)
        #expect(proof.observe(matchesOwner: true, observation: .stopped, now: 4) == .wait)

        for observation: RequestedVZStopProof.Observation in [.unavailable, .stopped, .stopping] {
            var proof = RequestedVZStopProof()
            #expect(proof.begin(observation: observation, now: 1) == .preserve)
        }
    }

    @Test func staleCallbackCannotSealAndDeadlineCannotMove() {
        var proof = RequestedVZStopProof()
        let first: UInt64 = 100
        let end = first + RequestedVZStopProof.timeoutNanoseconds
        #expect(proof.begin(observation: .runningOrPaused, now: first) == .callStop)
        #expect(proof.callback(matchesOwner: false, succeeded: true, observation: .stopped, now: 101) == .wait)
        #expect(proof.observe(matchesOwner: true, observation: .stopped, now: 102) == .wait)
        #expect(proof.begin(observation: .runningOrPaused, now: end - 2) == .wait)
        #expect(proof.expire(now: end - 1) == .wait)
        #expect(proof.callback(matchesOwner: true, succeeded: true, observation: .stopped, now: end) == .preserve)
        #expect(proof.expire(now: end + 1) == .wait)

        var silent = RequestedVZStopProof()
        #expect(silent.begin(observation: .runningOrPaused, now: first) == .callStop)
        #expect(silent.expire(now: end) == .preserve) // no callback, no observer
    }

    @Test func deadlineArithmeticNeverWrapsOrChangesTheTerminalDecision() {
        let lastValidStart = UInt64.max - RequestedVZStopProof.timeoutNanoseconds
        var valid = RequestedVZStopProof()
        #expect(!valid.requested)
        #expect(valid.begin(observation: .runningOrPaused, now: lastValidStart) == .callStop)
        #expect(valid.requested)
        #expect(valid.expire(now: UInt64.max - 1) == .wait)
        #expect(valid.expire(now: UInt64.max) == .preserve)
        #expect(valid.callback(matchesOwner: true, succeeded: true, observation: .stopped,
                               now: UInt64.max) == .wait)

        var unrepresentable = RequestedVZStopProof()
        #expect(unrepresentable.begin(observation: .runningOrPaused,
                                       now: lastValidStart + 1) == .preserve)
        #expect(unrepresentable.requested)
        #expect(unrepresentable.begin(observation: .runningOrPaused, now: 1) == .wait)
        #expect(unrepresentable.callback(matchesOwner: true, succeeded: true,
                                         observation: .stopped, now: 2) == .wait)
    }

    @Test func requestedReceiptRequiresTypedProviderEvidenceAndDoesNotUpgradeHistory() throws {
        let name = "proof-test"
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(
            "vz-requested-proof-\(UUID().uuidString)", isDirectory: true
        )
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let old = TerminalEvent(
            schema: 1, name: name, generation: "abc", attempt_id: nil,
            monotonic_ns: 1, stop_reason: .requested, flush_outcome: .unknown
        )
        #expect(throws: HelperError.self) { try StateStore.writeTerminalEvent(old, root: root) }
        let url = try StateStore.terminalURL(root: root, name: name)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        let oldBytes = try JSONEncoder().encode(old)
        try oldBytes.write(to: url)
        let parsed = try JSONDecoder().decode(TerminalEvent.self, from: oldBytes)
        #expect(parsed.provider_state == nil)
        var proved = old
        proved.provider_state = .stopped
        #expect(throws: HelperError.self) { try StateStore.writeTerminalEvent(proved, root: root) }
        #expect(try Data(contentsOf: url) == oldBytes)
        try FileManager.default.removeItem(at: url)
        try StateStore.writeTerminalEvent(proved, root: root)
        let bytes = try Data(contentsOf: url)
        let json = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        #expect(json["schema"] as? Int == 1)
        #expect(json["stop_reason"] as? String == "requested")
        #expect(json["provider_state"] as? String == "stopped")
        #expect(json["flush_outcome"] as? String == "unknown")
    }
}
