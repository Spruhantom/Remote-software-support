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
impl Default for OrganisationId {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}
impl Default for DeviceId {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}
impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_unique() {
        assert_ne!(OrganisationId::new(), OrganisationId::new());
        assert_ne!(DeviceId::new(), DeviceId::new());
        assert_ne!(SessionId::new(), SessionId::new());
    }

    #[test]
    fn defaults_generate_non_nil_identifiers() {
        assert!(!OrganisationId::default().0.is_nil());
        assert!(!DeviceId::default().0.is_nil());
        assert!(!SessionId::default().0.is_nil());
    }
}
