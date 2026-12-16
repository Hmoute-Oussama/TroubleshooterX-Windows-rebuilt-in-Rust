use crate::error::DiagnosticError;
use crate::traits::Troubleshooter;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

/// Thread-safe registry of available troubleshooters.
#[derive(Clone, Default)]
pub struct TroubleshooterRegistry {
    modules: Arc<RwLock<BTreeMap<String, Arc<dyn Troubleshooter>>>>,
}

impl TroubleshooterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<T: Troubleshooter + 'static>(&self, module: T) -> &Self {
        self.register_arc(Arc::new(module))
    }

    pub fn register_arc(&self, module: Arc<dyn Troubleshooter>) -> &Self {
        let id = module.id().to_string();
        if let Ok(mut guard) = self.modules.write() {
            guard.insert(id, module);
        }
        self
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn Troubleshooter>> {
        self.modules.read().ok()?.get(id).cloned()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.get(id).is_some()
    }

    pub fn list(&self) -> Vec<Arc<dyn Troubleshooter>> {
        self.modules
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn ids(&self) -> Vec<String> {
        self.modules
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn require(&self, id: &str) -> Result<Arc<dyn Troubleshooter>, DiagnosticError> {
        self.get(id)
            .ok_or_else(|| DiagnosticError::UnknownTroubleshooter(id.to_string()))
    }
}
