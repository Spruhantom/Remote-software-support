//! Shared, serialisable domain primitives.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OrganisationId(pub Uuid);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceId(pub Uuid);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub Uuid);

impl OrganisationId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}
impl DeviceId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}
impl SessionId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_unique() {
        assert_ne!(DeviceId::new(), DeviceId::new());
        assert_ne!(SessionId::new(), SessionId::new());
    }
}
