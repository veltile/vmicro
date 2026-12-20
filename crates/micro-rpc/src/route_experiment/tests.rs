use super::*;

#[test]
fn canonical_open_has_logical_destination_and_service_only() {
    let request = OpenRequest::new("server.A_1", "http-2").unwrap();
    let frame = request.encode();
    assert_eq!(frame, b"VLTR\x01\x0a\x06server.A_1http-2");
    let prefix = frame.first_chunk().unwrap();
    assert_eq!(frame_length(prefix), Ok(frame.len()));
    assert_eq!(OpenRequest::parse(&frame), Ok(request));

    // The bytes can name a manifest entry; neither the parser nor the
    // broker is meant to interpret a dotted label as a network address.
    assert!(OpenRequest::new("10.0.0.1", "web").is_ok());
}

#[test]
fn every_incomplete_prefix_and_body_is_rejected_without_guessing() {
    let frame = OpenRequest::new("server", "http").unwrap().encode();
    for end in 0..frame.len() {
        assert_eq!(
            OpenRequest::parse(&frame[..end]),
            Err(HeaderError::Truncated)
        );
    }
    let mut unexpected_data = frame;
    unexpected_data.push(0);
    assert_eq!(
        OpenRequest::parse(&unexpected_data),
        Err(HeaderError::TrailingBytes)
    );
}

#[test]
fn lengths_are_checked_before_a_body_can_be_read() {
    let max_dest = "z".repeat(MAX_DESTINATION_BYTES);
    let max_service = "a".repeat(MAX_SERVICE_BYTES);
    let frame = OpenRequest::new(&max_dest, &max_service).unwrap().encode();
    assert_eq!(frame.len(), MAX_OPEN_BYTES);
    assert_eq!(
        frame_length(frame.first_chunk().unwrap()),
        Ok(MAX_OPEN_BYTES)
    );
    for value in [0, (MAX_DESTINATION_BYTES + 1) as u8, u8::MAX] {
        let mut prefix = *b"VLTR\x01\x01\x01";
        prefix[5] = value;
        assert_eq!(frame_length(&prefix), Err(HeaderError::DestinationLength));
    }
    for value in [0, (MAX_SERVICE_BYTES + 1) as u8, u8::MAX] {
        let mut prefix = *b"VLTR\x01\x01\x01";
        prefix[6] = value;
        assert_eq!(frame_length(&prefix), Err(HeaderError::ServiceLength));
    }
}

#[test]
fn other_protocols_versions_and_non_tokens_are_not_route_requests() {
    assert_eq!(
        frame_length(b"TEST\x01\x01\x01"),
        Err(HeaderError::WrongRouteProtocol)
    );
    assert_eq!(
        frame_length(b"VLTR\x02\x01\x01"),
        Err(HeaderError::UnsupportedVersion)
    );
    for destination in ["server / other", "-server", "сервер"] {
        assert_eq!(
            OpenRequest::new(destination, "http"),
            Err(HeaderError::InvalidDestination)
        );
    }
    for service in ["Http", "-http", "http-", "tcp:80"] {
        assert_eq!(
            OpenRequest::new("server", service),
            Err(HeaderError::InvalidService)
        );
    }
    assert_eq!(
        OpenRequest::parse(b"VLTR\x01\x01\x01\xffs"),
        Err(HeaderError::InvalidDestination)
    );
}

#[test]
fn one_setup_budget_is_shared_and_expiry_cannot_establish_a_relay() {
    let accepted = Instant::now();
    let end = accepted + SETUP_TIME;
    let setup = SetupBudget::new(accepted).unwrap();
    assert_eq!(setup.deadline(accepted), Ok(end));
    assert_eq!(setup.deadline(end - Duration::from_millis(1)), Ok(end));
    assert_eq!(setup.deadline(end), Err(BudgetError::SetupExpired));
    assert!(matches!(setup.finish(end), Err(BudgetError::SetupExpired)));
}

#[test]
fn no_progress_never_renews_the_idle_window() {
    let accepted = Instant::now();
    let opens = accepted + Duration::from_millis(100);
    let mut payload = SetupBudget::new(accepted).unwrap().finish(opens).unwrap();
    let idle = opens + IDLE_TIME;
    let before_idle = idle - Duration::from_millis(1);
    assert_eq!(payload.deadline(before_idle), Ok(idle));
    assert_eq!(
        payload.next_chunk(Direction::ToService, 1, before_idle),
        Ok(1)
    );
    assert_eq!(
        payload.record_written(Direction::ToCaller, 0, before_idle),
        Ok(())
    );
    assert_eq!(payload.deadline(idle), Err(BudgetError::IdleExpired));
    assert_eq!(
        payload.record_written(Direction::ToCaller, 1, idle),
        Err(BudgetError::IdleExpired)
    );
}

#[test]
fn real_writes_extend_idle_but_never_the_absolute_deadline() {
    let accepted = Instant::now();
    let opens = accepted + Duration::from_millis(100);
    let mut payload = SetupBudget::new(accepted).unwrap().finish(opens).unwrap();
    for t in (10..60).step_by(10) {
        payload
            .record_written(Direction::ToService, 1, accepted + Duration::from_secs(t))
            .unwrap();
    }
    assert_eq!(
        payload.deadline(accepted + TOTAL_TIME - Duration::from_millis(1)),
        Ok(accepted + TOTAL_TIME)
    );
    assert_eq!(
        payload.deadline(accepted + TOTAL_TIME),
        Err(BudgetError::LifetimeExpired)
    );
    assert_eq!(payload.deadline(opens), Err(BudgetError::ClockWentBack));
}

#[test]
fn payload_counts_are_directional_and_partial_writes_charge_only_progress() {
    let now = Instant::now();
    let mut payload = SetupBudget::new(now).unwrap().finish(now).unwrap();
    let direction = Direction::ToService;
    assert_eq!(
        payload.next_chunk(direction, usize::MAX, now),
        Ok(BUFFER_BYTES_PER_DIRECTION)
    );
    assert_eq!(
        payload.record_written(direction, BUFFER_BYTES_PER_DIRECTION + 1, now),
        Err(BudgetError::InvalidProgress)
    );
    let full_chunks = PAYLOAD_BYTES_PER_DIRECTION / BUFFER_BYTES_PER_DIRECTION;
    for _ in 1..full_chunks {
        payload
            .record_written(direction, BUFFER_BYTES_PER_DIRECTION, now)
            .unwrap();
    }
    payload
        .record_written(direction, BUFFER_BYTES_PER_DIRECTION - 2, now)
        .unwrap();
    assert_eq!(
        payload.next_chunk(direction, BUFFER_BYTES_PER_DIRECTION, now),
        Ok(2)
    );
    assert_eq!(
        payload.record_written(direction, 3, now),
        Err(BudgetError::InvalidProgress)
    );
    payload.record_written(direction, 1, now).unwrap();
    assert_eq!(payload.next_chunk(direction, 2, now), Ok(1));
    payload.record_written(direction, 1, now).unwrap();
    assert_eq!(
        payload.next_chunk(direction, 1, now),
        Err(BudgetError::BytesExhausted)
    );
    assert_eq!(
        payload.next_chunk(Direction::ToCaller, BUFFER_BYTES_PER_DIRECTION, now),
        Ok(BUFFER_BYTES_PER_DIRECTION),
    );
}
