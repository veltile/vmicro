#if VELTILE_ROUTE_LAB
import Darwin

/// Neither PID nor paths come from a wire request. This token is launch
/// lineage only, not attestation of any same-UID program or a role/epoch grant.
struct RouteLabParentLineage: Equatable {
    struct Process: Equatable {
        let pid: pid_t
        let birthSeconds: UInt64
        let birthMicros: UInt64
        let effectiveUID: uid_t
    }

    struct Peer: Equatable {
        let pid: pid_t
        let effectiveUID: uid_t
        let socket: UInt64
        let peerSocket: UInt64
    }

    struct Observe {
        let parentPID: () -> pid_t
        let process: (pid_t) -> Process?
        let peer: (Int32) -> Peer?

        static let kernel = Observe(parentPID: { getppid() }, process: { pid in
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
                  info.pbi_pid == UInt32(pid), info.pbi_status != SZOMB,
                  info.pbi_start_tvsec > 0, info.pbi_start_tvusec < 1_000_000
            else { return nil }
            return Process(pid: pid, birthSeconds: info.pbi_start_tvsec,
                           birthMicros: info.pbi_start_tvusec, effectiveUID: info.pbi_uid)
        }, peer: { fd in
            var pid: pid_t = 0
            var length = socklen_t(MemoryLayout<pid_t>.size)
            var uid: uid_t = 0
            var group: gid_t = 0
            var info = socket_fdinfo()
            let socketInfoSize = Int32(MemoryLayout<socket_fdinfo>.size)
            guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0,
                  length == socklen_t(MemoryLayout<pid_t>.size), pid > 1,
                  getpeereid(fd, &uid, &group) == 0,
                  proc_pidfdinfo(getpid(), fd, PROC_PIDFDSOCKETINFO, &info, socketInfoSize) == socketInfoSize,
                  info.psi.soi_family == AF_UNIX, info.psi.soi_type == SOCK_STREAM,
                  info.psi.soi_kind == SOCKINFO_UN, info.psi.soi_so != 0,
                  info.psi.soi_proto.pri_un.unsi_conn_so != 0
            else { return nil }
            return Peer(pid: pid, effectiveUID: uid, socket: info.psi.soi_so,
                        peerSocket: info.psi.soi_proto.pri_un.unsi_conn_so)
        })
    }

    private let process: Process
    private let control: Peer
    private let data: Peer

    static func prove(
        controlFD: Int32, dataFD: Int32, observe: Observe = .kernel
    ) throws -> Self {
        // These are fixed child-local roles. Check in the caller before any
        // reservation/boot work and against the same cached token thereafter.
        guard controlFD == 3, dataFD == 4 else { throw RouteLabRefusal.parentLineage }
        let parent = observe.parentPID()
        guard parent > 1, let early = observe.process(parent), early.pid == parent,
              early.birthSeconds > 0, early.birthMicros < 1_000_000,
              let control = observe.peer(controlFD), let data = observe.peer(dataFD),
              control.pid == parent, data.pid == parent,
              control.effectiveUID == early.effectiveUID, data.effectiveUID == early.effectiveUID,
              ![control.socket, control.peerSocket, data.socket, data.peerSocket].contains(0),
              Set([control.socket, control.peerSocket, data.socket, data.peerSocket]).count == 4,
              observe.process(parent) == early, observe.parentPID() == parent
        else { throw RouteLabRefusal.parentLineage }
        return Self(process: early, control: control, data: data)
    }

    func revalidate(controlFD: Int32, dataFD: Int32, observe: Observe = .kernel) throws {
        guard try Self.prove(controlFD: controlFD, dataFD: dataFD, observe: observe) == self
        else { throw RouteLabRefusal.parentLineage }
    }
}
#endif
