import Darwin
import Foundation
import Testing
@testable import VZMicroKit

private func runtimeRecord(owner: String? = "local-1",
                           claim: String? = "33333333333333333333333333333333",
                           birth: UInt64? = 1_700_000_000_000_000_000) -> InstanceRecord {
    InstanceRecord(pid: 4312, socket_path: "/unused/relay.sock", image: "/unused/rootfs", created_unix: 1,
        generation: "123abc", attempt_id: "11111111111111111111111111111111",
        owner_run_id: owner, proc_start: birth, disk_id: "22222222222222222222222222222222",
        spawn_claim_id: claim)
}

@Test func stopControlGoldenBytesMatchTheExactLaunchTuple() throws {
    let bytes = try StopControl.requestBytes(name: "example", record: runtimeRecord())
    let expected = "VZCT2|ARM|example|123abc|local-1|11111111111111111111111111111111|"
        + "22222222222222222222222222222222|33333333333333333333333333333333|"
        + "4312|1700000000000000000\n"
    #expect(bytes == Array(expected.utf8))
    #expect(try StopControl.requestBytes(name: "example", record: runtimeRecord(birth: 9)) != bytes)
}

@Test func stopControlRefusesAmbiguousOrAbsentBinding() {
    for record in [runtimeRecord(owner: "local|1"), runtimeRecord(claim: nil),
                   runtimeRecord(claim: "00000000000000000000000000000000"),
                   runtimeRecord(birth: 0)] {
        #expect(throws: (any Error).self) {
            _ = try StopControl.requestBytes(name: "example", record: record)
        }
    }
}

@Test func stopControlDoesNotReplaceExistingEndpoint() throws {
    let root = "/tmp/vzctl-test-\(UUID().uuidString)"
    #expect(mkdir(root, 0o700) == 0)
    defer { try? FileManager.default.removeItem(atPath: root) }
    #expect(mkdir(root + "/ctl", 0o700) == 0)
    let path = root + "/ctl/stop"
    let existing = Data("retained control fixture\n".utf8)
    try existing.write(to: URL(fileURLWithPath: path))
    #expect(throws: (any Error).self) {
        _ = try StopControl(name: "example", instanceDir: root, record: runtimeRecord())
    }
    #expect(try Data(contentsOf: URL(fileURLWithPath: path)) == existing)
}

@Test func stopControlArmAndStandaloneWireVersionsCannotBeConfused() throws {
    let standalone = InstanceRecord(pid: 4312, socket_path: "/unused/relay.sock", image: "/unused/rootfs",
        created_unix: 1, generation: "123abc", proc_start: 1_700_000_000_000_000_000,
        spawn_claim_id: "33333333333333333333333333333333")
    let direct = String(decoding: try StopControl.requestBytes(name: "example", record: standalone), as: UTF8.self)
    let managed = String(decoding: try StopControl.requestBytes(name: "example", record: runtimeRecord()), as: UTF8.self)
    #expect(direct.hasPrefix("VZCT1|STOP|"))
    #expect(managed.hasPrefix("VZCT2|ARM|"))
    #expect(!StopControl.validShutdownBootIdentity("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
}

@Test func stopControlDifferentValidLaunchTupleNeverArmsTheCurrentPair() throws {
    let exact = try StopControl.requestBytes(name: "example", record: runtimeRecord())
    let altered = [
        try StopControl.requestBytes(name: "example", record: runtimeRecord(claim: "44444444444444444444444444444444")),
        try StopControl.requestBytes(name: "example", record: runtimeRecord(birth: 9)),
        try StopControl.requestBytes(name: "example", record: runtimeRecord(owner: "other-owner")),
        try StopControl.requestBytes(name: "other", record: runtimeRecord()),
        exact + [0],
        Array(exact.dropLast())
    ]
    #expect(StopControl.matchesExactFrame(exact, expected: exact))
    for bytes in altered {
        #expect(!StopControl.matchesExactFrame(bytes, expected: exact))
    }
}

@Test func stopControlRequiresAConnectedRunningOwnedGuestAndDoesNotRearm() {
    #expect(StopControl.permitsManagedArm(ownedLaunch: true, vmRunning: true, activePair: true, alreadyStopping: false))
    #expect(!StopControl.permitsManagedArm(ownedLaunch: false, vmRunning: true, activePair: true, alreadyStopping: false))
    #expect(!StopControl.permitsManagedArm(ownedLaunch: true, vmRunning: false, activePair: true, alreadyStopping: false))
    #expect(!StopControl.permitsManagedArm(ownedLaunch: true, vmRunning: true, activePair: false, alreadyStopping: false))
    #expect(!StopControl.permitsManagedArm(ownedLaunch: true, vmRunning: true, activePair: true, alreadyStopping: true))
}

@Test func stopControlNeedsBothGuestOriginAndObservedStopOfTheSameObject() {
    #expect(StopControl.confirmedGuestStop(sameMachine: true, acceptedControl: true, guestDidStop: true, stopped: true, failed: false))
    #expect(!StopControl.confirmedGuestStop(sameMachine: true, acceptedControl: true, guestDidStop: false, stopped: true, failed: false))
    #expect(!StopControl.confirmedGuestStop(sameMachine: true, acceptedControl: true, guestDidStop: true, stopped: false, failed: false))
    #expect(!StopControl.confirmedGuestStop(sameMachine: false, acceptedControl: true, guestDidStop: true, stopped: true, failed: false))
    #expect(!StopControl.confirmedGuestStop(sameMachine: true, acceptedControl: false, guestDidStop: true, stopped: true, failed: false))
    #expect(!StopControl.confirmedGuestStop(sameMachine: true, acceptedControl: true, guestDidStop: true, stopped: true, failed: true))
}

@Test func stopControlManagedArmPreservesRunnerOwnedMarkerAndRelay() {
    #expect(StopControl.retainRunnerState(managed: true, controlled: true))
    #expect(!StopControl.retainRunnerState(managed: false, controlled: true))
    #expect(!StopControl.retainRunnerState(managed: false, controlled: false))
}
