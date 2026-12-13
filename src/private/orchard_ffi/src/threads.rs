//! Process-wide proving budget. Verification never runs in this pool.
use std::sync::{Arc, Mutex};

#[cfg(feature = "multicore")]
type Workers = rayon::ThreadPool;
// A single-threaded build still shares one budget across all wallets.
#[cfg(not(feature = "multicore"))]
type Workers = Mutex<()>;

#[cfg(feature = "multicore")]
use super::NITO_PRIVATE_ERR_BUILD;

const MAX_THREADS: i32 = 16;

#[derive(Default)]
struct Prover {
    requested: i32,
    pool: Option<Arc<Workers>>,
}

#[repr(C)]
pub struct NitoOrchardThreads {
    pub requested: i32,
    pub effective: i32,
    pub maximum: i32,
}

impl Prover {
    fn settings(&self) -> NitoOrchardThreads {
        #[cfg(feature = "multicore")]
        let maximum = std::thread::available_parallelism()
            .map(|v| v.get().min(MAX_THREADS as usize) as i32)
            .unwrap_or(1);
        #[cfg(not(feature = "multicore"))]
        let maximum = 1;
        let effective = if self.requested == 0 {
            maximum
        } else {
            self.requested.min(maximum)
        };
        #[cfg(feature = "multicore")]
        let effective = self
            .pool
            .as_ref()
            .map_or(effective, |pool| pool.current_num_threads() as i32);
        NitoOrchardThreads {
            requested: self.requested,
            effective,
            maximum,
        }
    }

    fn set(&mut self, requested: i32) -> bool {
        if !(0..=MAX_THREADS).contains(&requested) {
            return false;
        }
        if requested != self.requested {
            // Do not overlap an old CPU budget with a replacement pool.
            if self.pool.as_ref().is_some_and(|p| Arc::strong_count(p) > 1) {
                return false;
            }
            self.pool = None;
            self.requested = requested;
        }
        true
    }

    fn workers(&mut self) -> Result<Arc<Workers>, (i32, String)> {
        if let Some(pool) = &self.pool {
            return Ok(Arc::clone(pool));
        }
        #[cfg(not(feature = "multicore"))]
        let pool = Mutex::new(());
        #[cfg(feature = "multicore")]
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(self.settings().effective as usize)
            .thread_name(|i| format!("nito-prover-{i}"))
            .stack_size(8 * 1024 * 1024)
            .build()
            .map_err(|_| {
                (
                    NITO_PRIVATE_ERR_BUILD,
                    "cannot start Orchard proving threads".into(),
                )
            })?;
        let pool = Arc::new(pool);
        self.pool = Some(Arc::clone(&pool));
        Ok(pool)
    }
}

static PROVER: Mutex<Prover> = Mutex::new(Prover {
    requested: 0,
    pool: None,
});

#[no_mangle]
pub extern "C" fn nito_orchard_get_threads() -> NitoOrchardThreads {
    PROVER.lock().unwrap_or_else(|e| e.into_inner()).settings()
}

#[no_mangle]
pub extern "C" fn nito_orchard_set_threads(requested: i32) -> bool {
    PROVER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .set(requested)
}

pub(super) fn prove<T: Send>(
    job: impl FnOnce() -> Result<T, (i32, String)> + Send,
) -> Result<T, (i32, String)> {
    let pool = PROVER.lock().unwrap_or_else(|e| e.into_inner()).workers()?;
    // Never hold the configuration lock across a proof.
    #[cfg(feature = "multicore")]
    {
        pool.install(job)
    }
    #[cfg(not(feature = "multicore"))]
    {
        let _guard = pool.lock().unwrap_or_else(|e| e.into_inner());
        job()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_prover_settings() {
        let mut p = Prover::default();
        assert_eq!(p.settings().requested, 0);
        assert_eq!(p.settings().effective, p.settings().maximum);
        assert!((1..=16).contains(&p.settings().maximum));
        assert!(p.set(1));
        assert_eq!(p.settings().effective, 1);
        assert!(!p.set(-1));
        assert!(!p.set(17));
        assert_eq!(p.settings().requested, 1);
        assert!(p.set(16));
        assert_eq!(p.settings().effective, p.settings().maximum);
        assert!(p.set(0));
    }

    #[test]
    fn changes_only_between_proofs() {
        let mut p = Prover::default();
        assert!(p.set(1));
        let pool = p.workers().unwrap();
        #[cfg(feature = "multicore")]
        assert_eq!(pool.install(rayon::current_num_threads), 1);
        assert!(Arc::ptr_eq(&pool, &p.workers().unwrap()));
        assert!(p.set(1));
        assert!(!p.set(2));
        drop(pool);
        assert!(p.set(2));
        #[cfg(feature = "multicore")]
        let expected = 2.min(p.settings().maximum) as usize;
        #[cfg(feature = "multicore")]
        assert_eq!(
            p.workers().unwrap().install(rayon::current_num_threads),
            expected
        );
    }
}
