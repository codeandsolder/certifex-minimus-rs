//! Durable per-node generation reservations. Certificate material can be
//! prepared and installed before an ownership transaction commits; its
//! generation must never be reused after that transaction is abandoned.
use std::{io, path::PathBuf};

use certifex_core::Generation;
use tokio::fs;

use super::{ControllerError, durable_replace, encoded_node_id};

pub struct GenerationLedger {
    directory: PathBuf,
}

#[derive(Clone, Copy)]
pub enum GenerationRequest {
    New { committed: Option<Generation> },
    Reuse { committed: Generation },
}

impl GenerationLedger {
    pub async fn open(directory: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&directory).await?;
        Ok(Self { directory })
    }

    /// The caller holds the registrar mutation lock. Allocation precedes
    /// any issuance/installation, and a reservation is never rolled back.
    pub async fn reserve(
        &self,
        node_id: &str,
        request: GenerationRequest,
    ) -> Result<Generation, ControllerError> {
        let committed = match request {
            GenerationRequest::New { committed } => committed,
            GenerationRequest::Reuse { committed } => Some(committed),
        };
        // If a previous rename succeeded but the directory sync failed,
        // settle it before using the visible high-water mark.
        fs::File::open(&self.directory).await?.sync_all().await?;
        let path = self
            .directory
            .join(format!("{}.json", encoded_node_id(node_id)));
        let allocated: Option<Generation> = match fs::read(&path).await {
            Ok(bytes) => Some(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let latest = allocated.max(committed);
        if let GenerationRequest::Reuse { committed } = request
            && latest == Some(committed)
        {
            // The identical committed chain already owns this generation.
            return Ok(committed);
        }
        let next = match latest {
            Some(generation) => generation
                .checked_add(1)
                .ok_or(ControllerError::GenerationExhausted)?,
            None => Generation::MIN,
        };
        durable_replace(&path, &serde_json::to_vec(&next)?).await?;
        Ok(next)
    }
}
