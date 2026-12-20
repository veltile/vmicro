#if VELTILE_ROUTE_LAB
import Darwin
import Testing
@testable import VZMicroKit

@Suite struct RouteLabParentLineageTests {
    private let pid: pid_t = 73
    private let uid: uid_t = 501

    private func process(_ birth: UInt64 = 5, uid: uid_t = 501) -> RouteLabParentLineage.Process {
        .init(pid: pid, birthSeconds: birth, birthMicros: 101, effectiveUID: uid)
    }

    private func peer(_ fd: Int32, pid: pid_t = 73, uid: uid_t = 501,
                      offset: UInt64 = 0) -> RouteLabParentLineage.Peer {
        .init(pid: pid, effectiveUID: uid, socket: UInt64(fd) * 3 + offset,
              peerSocket: UInt64(fd) * 3 + 1 + offset)
    }

    private func valid(offset: UInt64 = 0, birth: UInt64 = 5) -> RouteLabParentLineage.Observe {
        .init(parentPID: { pid }, process: { _ in process(birth) }, peer: { peer($0, offset: offset) })
    }

    @Test func holdsBothFixedSocketObjectsAndTheOriginalBirth() throws {
        let prior = try RouteLabParentLineage.prove(controlFD: 3, dataFD: 4, observe: valid())
        try prior.revalidate(controlFD: 3, dataFD: 4, observe: valid())
        #expect(throws: RouteLabRefusal.parentLineage) {
            try prior.revalidate(controlFD: 3, dataFD: 4, observe: valid(offset: 100))
        }
        #expect(throws: RouteLabRefusal.parentLineage) {
            try prior.revalidate(controlFD: 3, dataFD: 4, observe: valid(birth: 9))
        }
        #expect(throws: RouteLabRefusal.parentLineage) {
            try RouteLabParentLineage.prove(controlFD: 4, dataFD: 3, observe: valid())
        }
    }

    @Test func anyForeignPeerCredentialOrPidRefusesEvenIfOtherFdMatches() {
        for bad in [Int32(3), 4] {
            for wrongUID in [true, false] {
                let observe = RouteLabParentLineage.Observe(
                    parentPID: { pid }, process: { _ in process() }, peer: { fd in
                        guard fd == bad else { return peer(fd) }
                        return wrongUID ? peer(fd, uid: uid + 1) : peer(fd, pid: pid + 1)
                    })
                #expect(throws: RouteLabRefusal.parentLineage) {
                    try RouteLabParentLineage.prove(controlFD: 3, dataFD: 4, observe: observe)
                }
            }
        }
    }

    @Test func rejectsReparentingPidReuseEffectiveUIDChangeAndParentExitWithinBracket() {
        for change in ["pid", "birth", "uid", "exit"] {
            var parentReads = 0
            var processReads = 0
            let observe = RouteLabParentLineage.Observe(parentPID: {
                parentReads += 1
                return change == "pid" && parentReads > 1 ? pid + 1 : pid
            }, process: { _ in
                processReads += 1
                if processReads == 1 { return process() }
                switch change {
                case "birth": return process(8)
                case "uid": return process(uid: uid + 1)
                case "exit": return nil
                default: return process()
                }
            }, peer: { peer($0) })
            #expect(throws: RouteLabRefusal.parentLineage) {
                try RouteLabParentLineage.prove(controlFD: 3, dataFD: 4, observe: observe)
            }
        }
    }
}
#endif
