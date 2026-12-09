//! Minimal session state machine: attended sessions require customer approval.
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tomos_common::{DeviceId, OrganisationId, SessionId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    AwaitingCustomerApproval,
    Active,
    Rejected,
    Ended,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    Attended,
    EnrolledUnattended,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupportSession {
    pub id: SessionId,
    pub organisation_id: OrganisationId,
    pub customer_device_id: DeviceId,
    pub state: SessionState,
    pub access_mode: AccessMode,
    pub customer_approved_at_unix: Option<i64>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("session is not awaiting customer approval")]
    NotAwaitingApproval,
    #[error("approval timestamp must be positive")]
    InvalidApprovalTimestamp,
    #[error("session is not active")]
    NotActive,
}

impl SupportSession {
    pub fn new(
        organisation_id: OrganisationId,
        customer_device_id: DeviceId,
        access_mode: AccessMode,
    ) -> Self {
        Self {
            id: SessionId::new(),
            organisation_id,
            customer_device_id,
            state: SessionState::AwaitingCustomerApproval,
            access_mode,
            customer_approved_at_unix: None,
        }
    }

    pub fn approve(&mut self, timestamp: i64) -> Result<(), SessionError> {
        if self.state != SessionState::AwaitingCustomerApproval {
            return Err(SessionError::NotAwaitingApproval);
        }
        if timestamp <= 0 {
            return Err(SessionError::InvalidApprovalTimestamp);
        }
        self.customer_approved_at_unix = Some(timestamp);
        self.state = SessionState::Active;
        Ok(())
    }

    pub fn reject(&mut self) -> Result<(), SessionError> {
        if self.state != SessionState::AwaitingCustomerApproval {
            return Err(SessionError::NotAwaitingApproval);
        }
        self.state = SessionState::Rejected;
        Ok(())
    }

    pub fn end(&mut self) -> Result<(), SessionError> {
        if self.state != SessionState::Active {
            return Err(SessionError::NotActive);
        }
        self.state = SessionState::Ended;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> SupportSession {
        SupportSession::new(
            OrganisationId::new(),
            DeviceId::new(),
            AccessMode::Attended,
        )
    }

    #[test]
    fn session_starts_pending() {
        let s = pending();
        assert_eq!(s.state, SessionState::AwaitingCustomerApproval);
        assert!(s.customer_approved_at_unix.is_none());
    }

    #[test]
    fn approval_activates_session() {
        let mut s = pending();
        s.approve(1_798_000_000).unwrap();
        assert_eq!(s.state, SessionState::Active);
    }

    #[test]
    fn cannot_approve_twice() {
        let mut s = pending();
        s.approve(1_798_000_000).unwrap();
        assert_eq!(
            s.approve(1_798_000_001),
            Err(SessionError::NotAwaitingApproval)
        );
    }
}
