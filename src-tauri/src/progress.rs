//! Hub de eventos de progreso (sustituye al EventEmitter + fork IPC del motor TS).
//! engineCore emite `EngineProgressEvent` por sessionId; la API SSE los difunde.

use std::collections::HashMap;

use parking_lot::Mutex;
use tokio::sync::broadcast;

const CHANNEL_CAPACITY: usize = 512;

#[derive(Default)]
pub struct ProgressHub {
    channels: Mutex<HashMap<String, broadcast::Sender<serde_json::Value>>>,
}

impl ProgressHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Suscripción del endpoint SSE `/api/sessions/:id/events`.
    pub fn subscribe(&self, session_id: &str) -> broadcast::Receiver<serde_json::Value> {
        let mut channels = self.channels.lock();
        let (tx, rx) = broadcast::channel(CHANNEL_CAPACITY);
        match channels.get(session_id) {
            Some(existing) => existing.subscribe(),
            None => {
                channels.insert(session_id.to_string(), tx.clone());
                rx
            }
        }
    }

    /// Emite un evento tipado (se serializa a camelCase, tal como el worker TS).
    pub fn emit(&self, session_id: &str, event: serde_json::Value) {
        let mut channels = self.channels.lock();
        let tx = match channels.get(session_id) {
            Some(tx) => tx.clone(),
            None => {
                let (tx, _) = broadcast::channel(CHANNEL_CAPACITY);
                channels.insert(session_id.to_string(), tx.clone());
                tx
            }
        };
        // Sin receptores: no pasa nada (el canal del broadcast muere solo).
        let _ = tx.send(event);
        // Si quedó sin receptores, retiramos el canal para no crecer sin límite.
        if tx.receiver_count() == 0 {
            channels.remove(session_id);
        }
    }

    /// Cierra el canal de una sesión (equivalente al cleanup del worker TS).
    #[allow(dead_code)] // disponible para el teardown explícito de sesiones
    pub fn end_session(&self, session_id: &str) {
        self.channels.lock().remove(session_id);
    }
}
