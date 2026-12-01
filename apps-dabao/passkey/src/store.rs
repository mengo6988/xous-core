//! RAM stand-in for the part of OpenSK's `persistent_store::Store` API that the CTAP code calls.
//!
//! vault2 backs that store with the PDDB, which the Dabao image does not have. This one holds the
//! volatile CTAP state (PIN hash, PIN retries, ...) and loses it on reboot. The secrets that must
//! survive a reboot go through `api::app_keys` instead.
use std::borrow::Borrow;
use std::collections::BTreeMap;

/// A RAM store cannot fail, so this has no values. It exists so the OpenSK call sites keep their `?`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {}

pub type StoreResult<T> = Result<T, StoreError>;

pub enum StoreUpdate<B: Borrow<[u8]>> {
    Insert { key: usize, value: B },
    Remove { key: usize },
}

pub struct StoreHandle {
    key: usize,
}

impl StoreHandle {
    pub fn get_key(&self) -> usize {
        self.key
    }

    pub fn get_value(&self, store: &Store) -> StoreResult<Vec<u8>> {
        Ok(store.map.get(&self.key).cloned().unwrap_or_default())
    }
}

pub type StoreIter<'a> = Box<dyn Iterator<Item = StoreResult<StoreHandle>> + 'a>;

#[derive(Default)]
pub struct Store {
    map: BTreeMap<usize, Vec<u8>>,
}

impl Store {
    pub fn find(&self, key: usize) -> StoreResult<Option<Vec<u8>>> {
        Ok(self.map.get(&key).cloned())
    }

    pub fn find_handle(&self, key: usize) -> StoreResult<Option<StoreHandle>> {
        Ok(self.map.contains_key(&key).then_some(StoreHandle { key }))
    }

    pub fn insert(&mut self, key: usize, value: &[u8]) -> StoreResult<()> {
        self.map.insert(key, value.to_vec());
        Ok(())
    }

    pub fn remove(&mut self, key: usize) -> StoreResult<()> {
        self.map.remove(&key);
        Ok(())
    }

    pub fn transaction<B: Borrow<[u8]>>(&mut self, updates: &[StoreUpdate<B>]) -> StoreResult<()> {
        for update in updates {
            match update {
                StoreUpdate::Insert { key, value } => self.insert(*key, value.borrow())?,
                StoreUpdate::Remove { key } => self.remove(*key)?,
            }
        }
        Ok(())
    }

    /// Removes every entry with a key at or above `min_key`.
    pub fn clear(&mut self, min_key: usize) -> StoreResult<()> {
        self.map.retain(|&key, _| key < min_key);
        Ok(())
    }

    pub fn iter(&self) -> StoreResult<StoreIter<'_>> {
        Ok(Box::new(self.map.keys().map(|&key| Ok(StoreHandle { key }))))
    }
}
