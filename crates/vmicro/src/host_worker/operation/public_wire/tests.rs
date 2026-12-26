use super::{
    GuestCapabilities, GuestExit, GuestSample, HoldReason, LogKind, Operation, Outcome,
    ReadyReceipt, Reply, Request, SCHEMA, SessionBinding, StoppedReceipt, TargetKey, WaitKind,
    WireError, check_completed, check_opened,
};

fn digest(byte: char) -> String {
    byte.to_string().repeat(64)
}
fn id(byte: char) -> String {
    byte.to_string().repeat(32)
}
fn key() -> TargetKey {
    TargetKey {
        owner: format!("p{}", digest('a')),
        machine: "builder".into(),
        generation: id('1'),
        attempt: id('2'),
        disk_id: id('2'),
        manifest_rel: "projects/demo/veltile.yaml".into(),
        manifest_sha256: digest('b'),
    }
}
fn session() -> SessionBinding {
    SessionBinding {
        installation: id('3'),
        host_boot_id: "12345678-1234-1234-abcd-123456789abc".into(),
        broker_incarnation: digest('4'),
        session_nonce: digest('5'),
        request_nonce: digest('6'),
        target_sha256: key().sha256().unwrap(),
        deadline_ms: 21_000,
    }
}
fn open() -> Request {
    Request::Open {
        schema: SCHEMA.into(),
        target: key(),
        request_nonce: digest('6'),
    }
}
fn command(operation: Operation) -> Request {
    Request::Command {
        schema: SCHEMA.into(),
        session: session(),
        target: key(),
        command: operation,
    }
}
fn reply(outcome: Outcome) -> Reply {
    Reply::Completed {
        schema: SCHEMA.into(),
        session: session(),
        target_sha256: key().sha256().unwrap(),
        outcome,
    }
}
fn ready() -> ReadyReceipt {
    ReadyReceipt {
        commit_sha256: digest('7'),
        dispatch_id: digest('8'),
        capabilities: GuestCapabilities {
            peer_v2: true,
            exec2: true,
            flush: true,
        },
    }
}
fn stopped() -> StoppedReceipt {
    StoppedReceipt {
        terminal_v3_sha256: digest('9'),
        commit_sha256: digest('7'),
        flush_receipt_sha256: digest('a'),
        wait_kind: WaitKind::Exited,
        wait_code: 0,
    }
}

#[test]
fn canonical_open_and_command_exact_roundtrip() {
    let open = open();
    let bytes = open.encode().unwrap();
    assert_eq!(Request::parse(&bytes), Ok(open));
    assert!(
        std::str::from_utf8(&bytes)
            .unwrap()
            .starts_with("{\"phase\":\"open\",\"request_nonce\":")
    );
    let command = command(Operation::Create);
    assert_eq!(Request::parse(&command.encode().unwrap()), Ok(command));
    assert_eq!(Operation::Create.descriptor_count(), 1);
    assert_eq!(Operation::Status.descriptor_count(), 0);
}

#[test]
fn noncanonical_duplicate_unknown_and_invalid_keys_refused() {
    let bytes = open().encode().unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    for raw in [
        format!(" {text}"),
        text.replace(
            "\"phase\":\"open\"",
            "\"phase\":\"open\",\"phase\":\"open\"",
        ),
        text.replace(
            "\"phase\":\"open\"",
            "\"phase\":\"open\",\"root_path\":\"/tmp\"",
        ),
    ] {
        assert!(Request::parse(raw.as_bytes()).is_err());
    }
    for bad in [
        "../manifest.yaml",
        "/absolute.yaml",
        "projects//a.yaml",
        "projects/../a.yaml",
    ] {
        let invalid = TargetKey {
            manifest_rel: bad.into(),
            ..key()
        };
        assert_eq!(invalid.validate(), Err(WireError::Identity));
    }
    assert!(
        TargetKey {
            owner: format!("p{}", digest('0')),
            ..key()
        }
        .validate()
        .is_err()
    );
    let mismatched = TargetKey {
        disk_id: id('e'),
        ..key()
    };
    assert_eq!(
        Operation::Create.validate(&mismatched),
        Err(WireError::Mismatch)
    );
}

#[test]
fn challenge_binds_exact_install_boot_target_and_deadline() {
    let session = session();
    let opened = Reply::Opened {
        schema: SCHEMA.into(),
        session: session.clone(),
    };
    assert_eq!(
        check_opened(
            opened.clone(),
            &open(),
            &session.installation,
            &session.host_boot_id,
            1_000
        ),
        Ok(session.clone())
    );
    assert_eq!(
        check_opened(
            opened.clone(),
            &open(),
            &id('a'),
            &session.host_boot_id,
            1_000
        ),
        Err(WireError::Mismatch)
    );
    assert_eq!(
        check_opened(
            opened.clone(),
            &open(),
            &session.installation,
            &session.host_boot_id,
            21_000
        ),
        Err(WireError::Deadline)
    );
    assert_eq!(
        check_opened(
            opened,
            &open(),
            &session.installation,
            &session.host_boot_id,
            999
        ),
        Err(WireError::Deadline)
    );
    assert_forged_opened_rejected(&session);
}

fn assert_forged_opened_rejected(session: &SessionBinding) {
    let forged = Reply::Opened {
        schema: SCHEMA.into(),
        session: SessionBinding {
            request_nonce: digest('f'),
            ..session.clone()
        },
    };
    assert_eq!(
        check_opened(
            forged,
            &open(),
            &session.installation,
            &session.host_boot_id,
            1_000
        ),
        Err(WireError::Mismatch)
    );
}

#[test]
fn actual_typed_outcome_requires_same_request_and_operation() {
    let actual = reply(Outcome::Ready { ready: ready() });
    assert!(check_completed(actual.clone(), &command(Operation::Create)).is_ok());
    assert_eq!(
        check_completed(actual, &command(Operation::Status)),
        Err(WireError::Mismatch)
    );
    let forged = Reply::Completed {
        schema: SCHEMA.into(),
        session: SessionBinding {
            session_nonce: digest('f'),
            ..session()
        },
        target_sha256: key().sha256().unwrap(),
        outcome: Outcome::Ready { ready: ready() },
    };
    assert_eq!(
        check_completed(forged, &command(Operation::Create)),
        Err(WireError::Mismatch)
    );
    let held = reply(Outcome::Hold {
        reason: HoldReason::PolicyDenied,
    });
    assert_eq!(
        check_completed(held, &command(Operation::Create)),
        Ok(Outcome::Hold {
            reason: HoldReason::PolicyDenied
        })
    );
}

#[test]
fn exec_preserves_binary_exit_and_bounds() {
    let operation = Operation::Exec {
        commit_sha256: digest('7'),
        argv: vec!["/bin/echo".into(), "hello".into()],
        timeout_ms: 100,
    };
    let result = Outcome::ExecResult {
        commit_sha256: digest('7'),
        exit: GuestExit::Code { code: 37 },
        stdout_hex: "00ff".into(),
        stderr_hex: String::new(),
    };
    let response = reply(result.clone());
    assert_eq!(
        check_completed(
            Reply::parse(&response.encode().unwrap()).unwrap(),
            &command(operation)
        ),
        Ok(result)
    );
    for argv in [vec![], vec!["\0".into()], vec!["x".repeat(4097)]] {
        let op = Operation::Exec {
            commit_sha256: digest('7'),
            argv,
            timeout_ms: 1,
        };
        assert!(op.validate(&key()).is_err());
    }
    assert!(
        reply(Outcome::ExecResult {
            commit_sha256: digest('7'),
            exit: GuestExit::Signal { signal: 0 },
            stdout_hex: "ff".into(),
            stderr_hex: String::new()
        })
        .encode()
        .is_err()
    );
}

#[test]
fn stats_and_logs_validate_counters_and_monotonic_cursor_shape() {
    let bad = GuestSample {
        cpu_total_ticks: Some(10),
        cpu_busy_ticks: Some(11),
        uptime_ms: None,
        mem_total_bytes: None,
        mem_available_bytes: None,
    };
    assert!(
        reply(Outcome::StatsPage {
            commit_sha256: digest('7'),
            sample: Some(bad)
        })
        .encode()
        .is_err()
    );
    let op = Operation::Logs {
        commit_sha256: digest('7'),
        log_kind: LogKind::Provider,
        cursor: Some(8),
        max_bytes: 1,
    };
    let stalled = Outcome::LogsPage {
        commit_sha256: digest('7'),
        bytes_hex: "aa".into(),
        log_kind: LogKind::Provider,
        next_cursor: Some(8),
        gap: false,
        truncated: false,
        complete: false,
    };
    assert_eq!(
        check_completed(reply(stalled), &command(op.clone())),
        Err(WireError::Mismatch)
    );
    let too_big = Outcome::LogsPage {
        commit_sha256: digest('7'),
        bytes_hex: "aabb".into(),
        log_kind: LogKind::Provider,
        next_cursor: None,
        gap: false,
        truncated: false,
        complete: true,
    };
    assert_eq!(
        check_completed(reply(too_big), &command(op)),
        Err(WireError::Mismatch)
    );
}

#[test]
fn stopped_and_purged_require_exact_normal_wait_and_prior_reference() {
    let op = Operation::Stop {
        commit_sha256: digest('7'),
    };
    let actual = Outcome::Stopped { stopped: stopped() };
    assert_eq!(
        check_completed(reply(actual.clone()), &command(op.clone())),
        Ok(actual)
    );
    let bad = StoppedReceipt {
        wait_code: 1,
        ..stopped()
    };
    assert!(reply(Outcome::Stopped { stopped: bad }).encode().is_err());
    assert_eq!(
        check_completed(
            reply(Outcome::Stopped {
                stopped: StoppedReceipt {
                    commit_sha256: digest('f'),
                    ..stopped()
                }
            }),
            &command(op)
        ),
        Err(WireError::Mismatch)
    );
    let purged = Outcome::Purged {
        terminal_v3_sha256: digest('9'),
        retirement_sha256: digest('b'),
    };
    assert_eq!(
        check_completed(
            reply(purged.clone()),
            &command(Operation::Purge {
                terminal_v3_sha256: digest('9')
            })
        ),
        Ok(purged.clone())
    );
    assert_eq!(
        check_completed(
            reply(purged),
            &command(Operation::Purge {
                terminal_v3_sha256: digest('f')
            })
        ),
        Err(WireError::Mismatch)
    );
}
