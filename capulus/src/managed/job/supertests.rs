use super::{JobPhase, bounded_detail, validate_transition};

const PHASES: [JobPhase; 10] = [
    JobPhase::Queued,
    JobPhase::Preparing,
    JobPhase::Toolchain,
    JobPhase::Building,
    JobPhase::Validating,
    JobPhase::Staging,
    JobPhase::CommittingSystem,
    JobPhase::RestartingAgent,
    JobPhase::Complete,
    JobPhase::Failed,
];

#[schematic::supertest]
fn phase_transitions_are_forward_only(current: u8, next: u8) {
    let from = usize::from(current) % PHASES.len();
    let to = usize::from(next) % PHASES.len();
    let terminal = matches!(PHASES[from], JobPhase::Complete | JobPhase::Failed);
    let allowed = !terminal && (PHASES[to] == JobPhase::Failed || to > from);
    assert_eq!(
        validate_transition(&PHASES[from], &PHASES[to]).is_ok(),
        allowed
    );
}

#[schematic::supertest]
fn public_job_detail_is_bounded(input: String) {
    let output = bounded_detail(input.clone());
    let count = input.chars().count();
    assert_eq!(output.chars().count(), count.min(2048));
    if count <= 2048 {
        assert_eq!(output, input);
    } else {
        let prefix = output.strip_suffix('…').unwrap();
        assert!(input.starts_with(prefix));
        assert_eq!(prefix.chars().count(), 2047);
    }
}

#[test]
fn all_phase_pairs() {
    for current in 0..PHASES.len() as u8 {
        for next in 0..PHASES.len() as u8 {
            phase_transitions_are_forward_only(current, next);
        }
    }
}

#[test]
fn unicode_detail_boundaries() {
    for size in [0, 1, 2047, 2048, 2049, 3000] {
        public_job_detail_is_bounded("a🦀e\u{301}…".chars().cycle().take(size).collect());
    }
}
